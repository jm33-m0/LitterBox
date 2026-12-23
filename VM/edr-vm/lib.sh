#!/usr/bin/env bash
# Host-side helpers shared by the EDR VM service and its setup scripts.
# Source this file; do not execute it.

EDR_VM_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../common.sh
source "$EDR_VM_DIR/../common.sh"

EDR_OEM_DIR="$EDR_VM_DIR/oem"
EDR_STORAGE_DIR="${EDR_STORAGE_DIR:-$MOUNT_POINT/edr-vm/storage}"
EDR_SHARE_DIR="${EDR_SHARE_DIR:-$MOUNT_POINT/edr-vm/share}"

EDR_SSH_KEY="${EDR_SSH_KEY:-$SSH_KEY}"
EDR_SSH_PORT="${EDR_SSH_PORT:-2223}"

FIBRATUS_VERSION="${FIBRATUS_VERSION:-3.1.1}"
STACK_VERSION="${STACK_VERSION:-9.2.1}"

resolve_whiskers_exe() {
  local candidate
  for candidate in \
    "$EDR_OEM_DIR/Whiskers.exe" \
    "$REPO_DIR/Whiskers/dist/Whiskers.exe" \
    "$REPO_DIR"/Whiskers/target/x86_64-pc-windows-*/release/Whiskers.exe; do
    if [ -f "$candidate" ]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  return 1
}

# Copy provisioning assets into the share exported to Windows as \\host.lan\Data.
stage_edr_share() {
  local oem_dir="$1" share_dir="$2" backend="${3:-}"
  mkdir -p "$share_dir"

  local whiskers
  if whiskers="$(resolve_whiskers_exe)"; then
    install -m 0755 "$whiskers" "$share_dir/Whiskers.exe"
  fi

  local asset
  for asset in enroll.cfg ca.crt fibratus.yml; do
    if [ -f "$oem_dir/$asset" ]; then
      install -m 0644 "$oem_dir/$asset" "$share_dir/$asset"
    fi
  done

  # Shared SSH scripts/config live in VM/oem/ to avoid duplication.
  for asset in configure-ssh.ps1 sshd_config; do
    if [ -f "$VM_DIR/oem/$asset" ]; then
      install -m 0644 "$VM_DIR/oem/$asset" "$share_dir/$asset"
    fi
  done
  stage_ssh_pubkey "$share_dir/ssh_authorized_keys"

  if [ -n "$backend" ]; then
    printf '%s\n' "$backend" > "$share_dir/edr-backend"
  else
    rm -f "$share_dir/edr-backend"
  fi
}

# Download the Fibratus MSI once and verify the release checksum.
ensure_fibratus_msi() {
  local share_dir="$1"
  local name="fibratus-${FIBRATUS_VERSION}-amd64.msi"
  [ -s "$share_dir/$name" ] && return 0

  mkdir -p "$share_dir"
  local url="https://github.com/rabbitstack/fibratus/releases/download/v${FIBRATUS_VERSION}/${name}"
  local part="$share_dir/$name.part"
  local hash_part="$share_dir/$name.sha256.part"
  echo "downloading $url" >&2
  if ! curl -fsSL "$url" -o "$part" ||
     ! curl -fsSL "$url.sha256" -o "$hash_part"; then
    rm -f "$part" "$hash_part"
    echo "failed to download $url" >&2
    return 1
  fi
  local expected actual
  expected="$(awk 'NR == 1 { print $1 }' "$hash_part")"
  actual="$(sha256sum "$part" | awk '{ print $1 }')"
  if [ -z "$expected" ] || [ "$expected" != "$actual" ]; then
    rm -f "$part" "$hash_part"
    echo "sha256 mismatch for $name" >&2
    return 1
  fi
  mv "$part" "$share_dir/$name"
  rm -f "$hash_part"
}

# Elastic Agent is only needed when Elastic enrollment is configured and not overridden by fibratus.
ensure_elastic_agent_zip() {
  local share_dir="$1"
  [ -f "$share_dir/enroll.cfg" ] || return 0
  local backend=""
  if [ -f "$share_dir/edr-backend" ]; then
    backend="$(tr -d '[:space:]' < "$share_dir/edr-backend")"
  fi
  [ "$backend" = "fibratus" ] && return 0
  local name="elastic-agent-${STACK_VERSION}-windows-x86_64.zip"
  [ -s "$share_dir/$name" ] && return 0

  mkdir -p "$share_dir"
  local url="https://artifacts.elastic.co/downloads/beats/elastic-agent/$name"
  echo "downloading $url" >&2
  if ! curl -fsSL "$url" -o "$share_dir/$name.part"; then
    rm -f "$share_dir/$name.part"
    return 1
  fi
  mv "$share_dir/$name.part" "$share_dir/$name"
}

wait_for_edr_ssh() {
  local timeout="${1:-600}"
  local deadline=$((SECONDS + timeout))
  while (( SECONDS < deadline )); do
    if ssh "${SSH_OPTS[@]}" -i "$EDR_SSH_KEY" -p "$EDR_SSH_PORT" \
      litterbox@127.0.0.1 'powershell -NoProfile -Command "exit 0"' \
      >/dev/null 2>&1; then
      return 0
    fi
    sleep 2
  done
  echo "timed out waiting for EDR guest SSH on 127.0.0.1:$EDR_SSH_PORT" >&2
  return 1
}

ensure_edr_vm_ready() {
  local timeout="${1:-600}"
  if systemctl_user is-active --quiet edr-vm.service 2>/dev/null; then
    wait_for_edr_ssh "$timeout"
    return
  fi
  local deadline=$((SECONDS + timeout))
  while (( SECONDS < deadline )); do
    local state
    state="$(systemctl_user is-active edr-vm.service 2>/dev/null || true)"
    if [ "$state" = "active" ]; then
      wait_for_edr_ssh "$((deadline - SECONDS))"
      return
    fi
    if [ "$state" = "inactive" ] || [ "$state" = "failed" ]; then
      if systemctl_user list-unit-files edr-vm.service --no-legend 2>/dev/null |
        grep -q '^edr-vm\.service'; then
        echo "starting edr-vm.service" >&2
        systemctl_user start edr-vm.service
      fi
      wait_for_edr_ssh "$((deadline - SECONDS))"
      return
    fi
    sleep 2
  done
  echo "timed out waiting for edr-vm.service to become active" >&2
  return 1
}

# Push the current provisioning scripts to the guest and run install.ps1 for the requested backend.
run_edr_guest_install() {
  local backend="$1" timeout="${2:-600}"
  ensure_edr_vm_ready "$timeout"
  scp -O "${SSH_OPTS[@]}" -i "$EDR_SSH_KEY" -P "$EDR_SSH_PORT" \
    "$EDR_OEM_DIR/install.ps1" "litterbox@127.0.0.1:C:/OEM/install.ps1" >&2
  scp -O "${SSH_OPTS[@]}" -i "$EDR_SSH_KEY" -P "$EDR_SSH_PORT" \
    "$VM_DIR/oem/configure-ssh.ps1" "litterbox@127.0.0.1:C:/OEM/configure-ssh.ps1" >&2
  ssh "${SSH_OPTS[@]}" -i "$EDR_SSH_KEY" -p "$EDR_SSH_PORT" \
    litterbox@127.0.0.1 \
    "powershell -NoProfile -ExecutionPolicy Bypass -File C:\\OEM\\install.ps1 -Backend $backend"
}
