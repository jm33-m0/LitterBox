#!/usr/bin/env bash
# Bootstrap the Elastic stack that backs the LitterBox EDR box.
#
# Idempotent: re-running only fills in what is missing. Steps:
#   1. TLS material (CA + per-node certs) in $STACK_DIR/certs
#   2. Start Elasticsearch, Kibana and Fleet Server
#   3. Point Fleet at the container DNS names the Windows guests reach over
#      the shared Podman bridge network
#   4. Install every prebuilt detection rule and enable it
#   5. Create the Elastic Defend policy (EDRComplete preset) + Fleet Server policy
#   6. Create a read-only API key for LitterBox and print the enrollment info
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../common.sh
source "$SCRIPT_DIR/../common.sh"

STACK_DIR="${STACK_DIR:-$MOUNT_POINT/elastic}"
STACK_VERSION="${STACK_VERSION:-9.2.1}"
COMPOSE=(podman-compose -f "$SCRIPT_DIR/compose.yaml")
ELASTIC_HOST="${ELASTIC_HOST:-elasticsearch}"
KIBANA_HOST="${KIBANA_HOST:-kibana}"
FLEET_HOST="${FLEET_HOST:-fleet-server}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# Start one service without letting podman-compose recreate it. Its
# config-diff recreate path kills a container and then refuses to rebuild it
# while Kibana/Fleet still depend on it; and with --no-recreate it leaves a
# stopped container created but not started. An existing container is simply
# started; a missing one is created. Apply compose changes with an explicit
# `podman-compose down` first.
ensure_container_lab_network() {
  local svc="$1"
  podman container exists "$svc" || return 0
  if ! podman inspect "$svc" --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' \
      | tr ' ' '\n' | grep -Fqx "$LAB_NETWORK"; then
    podman network connect "$LAB_NETWORK" "$svc" >/dev/null
  fi
}

stack_up() {
  local svc="$1"
  if podman container exists "$svc"; then
    podman start "$svc" >/dev/null
  else
    "${COMPOSE[@]}" up -d "$svc" >/dev/null
  fi
  ensure_container_lab_network "$svc"
}

# shellcheck source=/dev/null
if [ -f "$SCRIPT_DIR/.env" ]; then . "$SCRIPT_DIR/.env"; fi

: "${ELASTIC_PASSWORD:?set ELASTIC_PASSWORD in $SCRIPT_DIR/.env}"
: "${KIBANA_PASSWORD:?set KIBANA_PASSWORD in $SCRIPT_DIR/.env}"
: "${KIBANA_ENCRYPTION_KEY:?set KIBANA_ENCRYPTION_KEY in $SCRIPT_DIR/.env}"
export STACK_DIR STACK_VERSION ELASTIC_PASSWORD KIBANA_PASSWORD KIBANA_ENCRYPTION_KEY LAB_NETWORK

CA="$STACK_DIR/certs/ca/ca.crt"
ES="https://127.0.0.1:9200"
KB="https://127.0.0.1:5601"

log() { printf '\n==> %s\n' "$*"; }

curl_es() { curl -s --cacert "$CA" -u "elastic:$ELASTIC_PASSWORD" "$@"; }
curl_kb() {
  curl -s --cacert "$CA" -u "elastic:$ELASTIC_PASSWORD" \
    -H 'kbn-xsrf: true' -H 'Content-Type: application/json' "$@"
}

# ---------------------------------------------------------------- certs ----
gen_certs() {
  mkdir -p "$STACK_DIR"/{certs,elasticsearch/data,kibana/data}
  podman run --rm --user 0 \
    -e "EXTRA_SAN_IPS=${EXTRA_SAN_IPS:-}" \
    -v "$STACK_DIR/certs:/certs:z" \
    -v "$SCRIPT_DIR/gen-certs.sh:/gen-certs.sh:ro,Z" \
    "docker.elastic.co/elasticsearch/elasticsearch:$STACK_VERSION" \
    bash /gen-certs.sh
  # Containers run as non-root; the images use gid 0 for the data dirs.
  podman unshare chown -R 1000:0 "$STACK_DIR/elasticsearch/data" "$STACK_DIR/kibana/data"
}

wait_es() {
  for _ in $(seq 1 180); do
    if curl_es "$ES/_cluster/health" | grep -qE '"status":"(green|yellow)"'; then return 0; fi
    sleep 5
  done
  echo "Elasticsearch did not become healthy" >&2
  return 1
}

wait_kb() {
  for _ in $(seq 1 180); do
    if [ "$(curl -s --cacert "$CA" -o /dev/null -w '%{http_code}' "$KB/api/status")" = 200 ]; then
      return 0
    fi
    sleep 5
  done
  echo "Kibana did not become healthy" >&2
  return 1
}

wait_fleet() {
  for _ in $(seq 1 120); do
    if curl_kb "$KB/api/fleet/agents/setup" | grep -q '"isReady":true'; then return 0; fi
    sleep 5
  done
  echo "Fleet Server did not become ready" >&2
  return 1
}

# ----------------------------------------------------------------- stack ---
ensure_lab_network
gen_certs

log "starting elasticsearch"
stack_up elasticsearch
wait_es

log "setting kibana_system password"
curl_es -X POST "$ES/_security/user/kibana_system/_password" \
  -H 'Content-Type: application/json' \
  -d "{\"password\":\"$KIBANA_PASSWORD\"}" >/dev/null

log "starting kibana"
stack_up kibana
wait_kb

log "creating the Fleet Server agent policy"
if ! curl_kb "$KB/api/fleet/agent_policies" | jq -e '.items[] | select(.id=="fleet-server-policy")' >/dev/null; then
  curl_kb -X POST "$KB/api/fleet/agent_policies" \
    -d '{"id":"fleet-server-policy","name":"Fleet Server Policy","namespace":"default","monitoring_enabled":["logs","metrics"]}' >/dev/null
fi
if ! curl_kb "$KB/api/fleet/package_policies" | jq -e '.items[] | select(.policy_id=="fleet-server-policy" and .package.name=="fleet_server")' >/dev/null; then
  curl_kb -X POST "$KB/api/fleet/package_policies" \
    -d '{"name":"fleet-server","policy_id":"fleet-server-policy","namespace":"default",
         "package":{"name":"fleet_server","version":"1.6.0"},
         "inputs":[{"type":"fleet-server","enabled":true,"streams":[],"vars":{}}]}' >/dev/null
fi

log "starting fleet-server"
stack_up fleet-server
wait_fleet

# ------------------------------------------------------ fleet addressing ---
log "pointing Fleet at $FLEET_HOST and Elasticsearch at $ELASTIC_HOST"
fp=$(openssl x509 -in "$CA" -noout -fingerprint -sha256 \
  | cut -d= -f2 | tr -d ':' | tr 'A-Z' 'a-z')
host_id=$(curl_kb "$KB/api/fleet/fleet_server_hosts" | jq -r '.items[0].id // empty')
if [ -z "$host_id" ]; then
  code=$(curl_kb -X POST "$KB/api/fleet/fleet_server_hosts" \
    -d "{\"id\":\"fleet-default-host\",\"name\":\"default\",\"is_default\":true,\"host_urls\":[\"https://$FLEET_HOST:8220\"]}" \
    -o "$TMP_DIR/fleet-host.json" -w '%{http_code}')
else
  # Kibana rejects a request body that repeats the id on update.
  code=$(curl_kb -X PUT "$KB/api/fleet/fleet_server_hosts/$host_id" \
    -d "{\"name\":\"default\",\"is_default\":true,\"host_urls\":[\"https://$FLEET_HOST:8220\"]}" \
    -o "$TMP_DIR/fleet-host.json" -w '%{http_code}')
fi
if [ "$code" != 200 ]; then
  echo "failed to update Fleet server host ($code): $(cat "$TMP_DIR/fleet-host.json")" >&2
  exit 1
fi
code=$(curl_kb -X PUT "$KB/api/fleet/outputs/fleet-default-output" \
  -d "{\"name\":\"default\",\"type\":\"elasticsearch\",\"is_default\":true,\"is_default_monitoring\":true,
       \"hosts\":[\"https://$ELASTIC_HOST:9200\"],\"ca_trusted_fingerprint\":\"$fp\"}" \
  -o "$TMP_DIR/fleet-output.json" -w '%{http_code}')
if [ "$code" != 200 ]; then
  echo "failed to update Fleet output ($code): $(cat "$TMP_DIR/fleet-output.json")" >&2
  exit 1
fi

# ------------------------------------------------------------- rules ------
log "installing the prebuilt detection rules package"
curl_kb -X POST "$KB/api/fleet/epm/packages/security_detection_engine" \
  -d '{"force":true}' >/dev/null
curl_kb -X POST "$KB/api/detection_engine/index" >/dev/null || true

total=0
for _ in $(seq 1 60); do
  total=$(curl_kb "$KB/api/detection_engine/rules/_find?per_page=1" | jq -r '.total // 0')
  [ "${total:-0}" -gt 0 ] && break
  sleep 5
done
if [ "${total:-0}" -le 0 ]; then
  echo "prebuilt detection rules did not finish installing" >&2
  exit 1
fi
echo "rules installed: $total"

log "enabling every prebuilt rule"
curl_kb "$KB/api/detection_engine/rules/_find?per_page=5000&page=1" \
  | jq -r '[.data[].id]' > "$TMP_DIR/ruleids.json"
enabled=0
while read -r chunk; do
  code=$(curl_kb -X POST "$KB/api/detection_engine/rules/_bulk_action" \
    -d "{\"action\":\"enable\",\"ids\":$chunk}" -o /dev/null -w '%{http_code}')
  [ "$code" = 200 ] || { echo "rule batch failed: $code" >&2; exit 1; }
  enabled=$((enabled + $(jq 'length' <<<"$chunk")))
done < <(jq -c 'range(0; length; 100) as $i | .[$i:$i+100]' "$TMP_DIR/ruleids.json")
echo "rules enabled: $enabled"

# -------------------------------------------------- rule cadence ----
log "accelerating endpoint detection rules to a 1-minute schedule"
curl_kb "$KB/api/detection_engine/rules/_find?per_page=5000&page=1" \
  > "$TMP_DIR/rules.json"

# Prebuilt endpoint rules default to 5m (or slower) schedules, which made
# every LitterBox EDR run wait up to 7 minutes for the next rule tick.
# Elastic's bulk edit rejects immutable prebuilt rules, so PATCH each rule
# individually. Preserve each rule's original lookback (from - interval) so
# the scan window stays intact after shortening only the interval.
jq -r '
  def dur($s):
    ($s | capture("^(?<n>[0-9]+)(?<u>[smhd])$"))
    | ((.n | tonumber) * (if .u == "m" then 60 elif .u == "h" then 3600 elif .u == "d" then 86400 else 1 end));
  .data[]
  | select(
      (((.index // []) | map(tostring) | join(",") | test("logs-endpoint|endgame"))
       or ((.index // []) | map(tostring) | any(. == "logs-*")))
    )
  | select(.interval != "1m")
  | . as $r
  | (dur($r.from | sub("^now-"; "")) - dur($r.interval)) as $lookback
  | (if $lookback < 60 then 60 else $lookback end) as $lb
  | "\($r.rule_id)\tnow-\($lb + 60)s"
' "$TMP_DIR/rules.json" > "$TMP_DIR/rule-schedules.tsv"

schedule_count=$(wc -l < "$TMP_DIR/rule-schedules.tsv")
if [ "$schedule_count" -gt 0 ]; then
  export KB CA ELASTIC_PASSWORD
  patch_rule_schedule() {
    local rule_id="$1" from="$2" code
    code=$(curl -s --cacert "$CA" -u "elastic:$ELASTIC_PASSWORD" \
      -X PATCH -H 'kbn-xsrf: true' -H 'Content-Type: application/json' \
      "$KB/api/detection_engine/rules" \
      -d "{\"rule_id\":\"$rule_id\",\"interval\":\"1m\",\"from\":\"$from\"}" \
      -o /dev/null -w '%{http_code}')
    [ "$code" = 200 ] || {
      echo "rule schedule PATCH failed ($code) for $rule_id" >&2
      return 1
    }
  }
  export -f patch_rule_schedule
  if ! xargs -P 12 -n 2 bash -c 'patch_rule_schedule "$1" "$2"' _ \
      < "$TMP_DIR/rule-schedules.tsv"; then
    echo "failed to accelerate one or more rule schedules" >&2
    exit 1
  fi
fi
echo "endpoint rules moved to 1m: $schedule_count"

# ----------------------------------------------------- endpoint policy ----
log "creating the Elastic Defend policy"
pol=$(curl_kb "$KB/api/fleet/agent_policies" \
  | jq -r '.items[] | select(.name=="LitterBox EDR") | .id' | head -1)
if [ -z "$pol" ]; then
  pol=$(curl_kb -X POST "$KB/api/fleet/agent_policies" \
    -d '{"name":"LitterBox EDR","namespace":"default","monitoring_enabled":[]}' | jq -r '.item.id')
fi
echo "policy: $pol"

pkg=$(curl_kb "$KB/api/fleet/epm/packages/endpoint" | jq -r '.item.version')
if ! curl_kb "$KB/api/fleet/package_policies" \
    | jq -e --arg p "$pol" '.items[] | select(.policy_id==$p and .package.name=="endpoint")' >/dev/null; then
  # Malware prevention stays in prevent mode: LitterBox's analyzer treats a
  # blocked write/spawn as a detection outcome. Behaviour/ransomware/memory
  # protections are set to detect-only so a payload that reaches execution
  # still produces telemetry and rule alerts instead of being killed early.
  curl_kb -X POST "$KB/api/fleet/package_policies" \
    -d "{\"name\":\"Elastic Defend\",\"policy_id\":\"$pol\",
         \"package\":{\"name\":\"endpoint\",\"version\":\"$pkg\"},
         \"inputs\":[{\"enabled\":true,\"streams\":[],\"type\":\"endpoint\",
           \"config\":{\"integration_config\":{\"value\":{\"type\":\"endpoint\",
             \"endpointConfig\":{\"preset\":\"EDRComplete\",
               \"windows\":{\"malware\":{\"mode\":\"prevent\",\"blocklist\":true},
                 \"behavior_protection\":{\"mode\":\"detect\"},
                 \"memory_protection\":{\"mode\":\"detect\"},
                 \"ransomware\":{\"mode\":\"detect\"}}}}}}}}]}" >/dev/null
fi

# Basic licenses force the Windows malware popup back on in Kibana's policy
# factory. A modal "virus blocked" dialog on the EDR guest hangs the payload
# until someone clicks it; push the compiled policy with every Endpoint
# popup disabled directly through Fleet (idempotent).
log "disabling Elastic Endpoint user popups"
pp_id=$(curl_kb "$KB/api/fleet/package_policies" \
  | jq -r --arg p "$pol" \
      '.items[] | select(.policy_id==$p and .package.name=="endpoint") | .id' \
  | head -1)
if [ -n "$pp_id" ]; then
  curl_kb "$KB/api/fleet/package_policies/$pp_id" > "$TMP_DIR/endpoint-pp.json"
  if ! jq -e '.item.inputs[0].config.policy.value.windows.popup
      | (.malware.enabled == false)
        and (.ransomware.enabled == false)
        and (.memory_protection.enabled == false)
        and (.behavior_protection.enabled == false)
        and (.device_control.enabled == false)' \
      "$TMP_DIR/endpoint-pp.json" >/dev/null; then
    popup='{"malware":{"enabled":false,"message":""},"ransomware":{"enabled":false,"message":""},"memory_protection":{"enabled":false,"message":""},"behavior_protection":{"enabled":false,"message":""},"device_control":{"enabled":false,"message":""}}'
    jq --argjson popup "$popup" '.item | {
        name,
        description,
        namespace: (if (.namespace // "") == "" then "default" else .namespace end),
        policy_id,
        package: {name: .package.name, version: .package.version},
        enabled,
        inputs: (.inputs | map({
          type,
          enabled,
          streams: (.streams // []),
          config: (.config
            | .integration_config.value.endpointConfig.windows.popup = $popup
            | .policy.value.windows.popup = $popup)
        }))
      }' "$TMP_DIR/endpoint-pp.json" > "$TMP_DIR/endpoint-pp-update.json"
    curl_kb -X PUT "$KB/api/fleet/package_policies/$pp_id" \
      -d @"$TMP_DIR/endpoint-pp-update.json" >/dev/null
  fi
fi

# --------------------------------------------------------- litterbox key ---
log "creating the LitterBox API key"
keyfile="$STACK_DIR/litterbox-apikey"
if [ ! -s "$keyfile" ]; then
  curl_es -X POST "$ES/_security/api_key" -H 'Content-Type: application/json' \
    -d '{"name":"litterbox-alerts-read","role_descriptors":{
          "alerts-read":{"cluster":["monitor"],
            "indices":[{"names":[".internal.alerts-security.alerts-*",
                                  ".alerts-security.alerts-*",
                                  ".ds-logs-endpoint.alerts-*",
                                  "logs-endpoint.alerts-*",
                                  ".siem-signals-*"],
                        "privileges":["read","view_index_metadata"]}]}}}' \
    | jq -r '"\(.id):\(.api_key)"' | tr -d '\n' > "$keyfile"
  chmod 600 "$keyfile"
fi

# ------------------------------------------------------- enrollment info ---
log "enrollment details for the Windows EDR guest"
tok=$(curl_kb "$KB/api/fleet/enrollment_api_keys" \
  | jq -r --arg p "$pol" '.items[] | select(.policy_id==$p) | .api_key' | head -1)
if [ -z "$tok" ]; then
  tok=$(curl_kb -X POST "$KB/api/fleet/enrollment_api_keys" \
    -d "{\"name\":\"litterbox-edr\",\"policy_id\":\"$pol\"}" | jq -r '.item.api_key')
fi

# LitterBox builds the ApiKey header verbatim, so the profile carries the
# base64 of "<id>:<key>". Keep the raw file too for direct curl debugging.
b64key=$(tr -d '\n' < "$keyfile" | base64 -w0)
printf '%s\n' "$b64key" > "$STACK_DIR/litterbox-apikey.b64"
chmod 600 "$STACK_DIR/litterbox-apikey.b64"

# Both EDR product guests (edr-elastic and edr-fibratus) read this file and
# ca.crt from their \\host.lan\Data share at first logon; edr-vm/run.sh
# refreshes the copy on each product's share every boot. Writing it here
# keeps a single source of truth for stack addressing and shared credentials.
EDR_OEM_DIR="${EDR_OEM_DIR:-$SCRIPT_DIR/../edr-vm/oem}"
if [ -d "$EDR_OEM_DIR" ]; then
  cat > "$EDR_OEM_DIR/enroll.cfg" <<EOF
# Generated by elastic/bootstrap.sh. Consumed by C:\\OEM\\install.ps1.
FLEET_URL=https://$FLEET_HOST:8220
ENROLL_TOKEN=$tok
CA_FINGERPRINT=$fp
EOF
  cp -f "$CA" "$EDR_OEM_DIR/ca.crt"
fi

# LitterBox reads its EDR profile from Config/edr_profiles/*.yml and builds
# `Authorization: ApiKey <value>` verbatim, so the profile carries the base64
# of "<id>:<key>". Generated here (not by hand) so re-bootstrapping the stack
# never leaves the app pointing at a dead key.
LITTERBOX_DIR="${LITTERBOX_DIR:-$SCRIPT_DIR/../..}"
PROFILES_DIR="$LITTERBOX_DIR/Config/edr_profiles"
if [ -d "$PROFILES_DIR" ]; then
  cat > "$PROFILES_DIR/elastic.yml" <<EOF
# Generated by VM/elastic/bootstrap.sh - do not edit by hand.
#
# Payload flow: LitterBox --HTTP--> Whiskers (EDR guest, $EDR_AGENT_ALIAS:$EDR_AGENT_GUEST_PORT)
#               --> Elastic Defend on the same guest
#               --> this Elastic stack, queried for
#                   .ds-logs-endpoint.alerts-default-* and
#                   .internal.alerts-security.alerts-default-*
#
# Both Windows guests reach the EDR agent and Elastic stack over the shared
# Podman bridge network ($LAB_NETWORK) by container DNS name.
name: "elastic"
display_name: "Elastic Defend (local lab)"

agent_url: "http://$EDR_AGENT_ALIAS:$EDR_AGENT_GUEST_PORT"
elastic_url: "https://$ELASTIC_HOST:9200"
elastic_apikey: "$b64key"
elastic_verify_tls: false

# bootstrap.sh accelerates endpoint rules to a 1-minute schedule. Every
# 1m rule executes at a different phase. Worst case is one full cycle
# (60s) plus endpoint event shipping/ingest lag (~30s) and the analyzer's
# 8s settle window; 120s leaves margin without waiting two cycles.
wait_seconds_for_alerts: 120
av_block_wait_seconds: 60
# Payloads that check in are exercised through C2 while the EDR guest holds
# them alive. The 240s window leaves room for first-use BOF builds and the
# runtime validation suite.
exec_timeout_seconds: 240
EOF
  chmod 600 "$PROFILES_DIR/elastic.yml"
  echo "wrote $PROFILES_DIR/elastic.yml"
fi

cat <<EOF

  Fleet URL        : https://$FLEET_HOST:8220
  Kibana           : https://$KIBANA_HOST:5601   (elastic / \$ELASTIC_PASSWORD)
  ES               : https://$ELASTIC_HOST:9200
  CA fingerprint   : $fp
  Enrollment token : $tok
  LitterBox key    : $(cat "$keyfile")

EOF
