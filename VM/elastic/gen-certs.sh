#!/usr/bin/env bash
# Generates the CA and per-node TLS material for the Elastic stack.
# Runs inside the Elasticsearch image (certutil + unzip are there), as root,
# with $STACK_DIR/certs mounted at /certs.
set -euo pipefail

ESBIN=/usr/share/elasticsearch/bin
cd /certs

# Bump when the SAN list changes so existing node certs are reissued while the
# CA (and therefore existing agent trust) is preserved.
SAN_VERSION=2

if [ -f .san-version ] && [ "$(cat .san-version)" = "$SAN_VERSION" ] \
  && [ -f ca/ca.crt ] && [ -f elasticsearch/elasticsearch.chain.pem ] \
  && [ -f kibana/kibana.crt ] && [ -f fleet-server/fleet-server.crt ]; then
  echo "certs already present"
  exit 0
fi

if [ -f ca/ca.crt ] && [ -f ca/ca.key ]; then
  echo "reusing existing CA"
else
  rm -rf ca.zip ca
  "$ESBIN/elasticsearch-certutil" ca --silent --pem -out /certs/ca.zip
  unzip -q -o /certs/ca.zip -d /certs
  rm -f /certs/ca.zip
fi

san_ips="127.0.0.1, 169.254.1.2"
if [ -n "${EXTRA_SAN_IPS:-}" ]; then
  san_ips="$san_ips, $EXTRA_SAN_IPS"
fi

rm -rf certs.zip instances.yml elasticsearch kibana fleet-server

cat > /certs/instances.yml <<EOF
instances:
  # The Windows guests reach the stack over the shared Podman bridge network
  # by container DNS name. Podman's resolver also exposes the dns.podman
  # suffix, which Windows appends when resolving single-label names; the certs
  # have to name every address the agent may use.
  - name: elasticsearch
    dns: [elasticsearch, elasticsearch.dns.podman, localhost, host.containers.internal, host.docker.internal]
    ip: [$san_ips]
  - name: kibana
    dns: [kibana, kibana.dns.podman, localhost, host.containers.internal, host.docker.internal]
    ip: [$san_ips]
  - name: fleet-server
    dns: [fleet-server, fleet-server.dns.podman, localhost, host.containers.internal, host.docker.internal]
    ip: [$san_ips]
EOF

"$ESBIN/elasticsearch-certutil" cert --silent --pem \
  -in /certs/instances.yml \
  --ca-cert /certs/ca/ca.crt --ca-key /certs/ca/ca.key \
  -out /certs/certs.zip
unzip -q -o /certs/certs.zip -d /certs
rm -f /certs/certs.zip /certs/instances.yml

cat /certs/elasticsearch/elasticsearch.crt /certs/ca/ca.crt \
  > /certs/elasticsearch/elasticsearch.chain.pem

# Elasticsearch, Kibana and Fleet all run as non-root; the container's root
# group can read.
chmod -R a+rX /certs
printf '%s\n' "$SAN_VERSION" > /certs/.san-version
echo "certs generated"
