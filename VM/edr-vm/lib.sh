#!/usr/bin/env bash
# Host-side helpers shared by the EDR VM services and their setup scripts.
# Source this file; do not execute it.
#
# Two EDR VM images live side by side on the storage disk, named after the
# EDR product:
#   $MOUNT_POINT/edr-elastic/{storage,share}
#   $MOUNT_POINT/edr-fibratus/{storage,share}
# Only one runs at a time because both publish the same host ports and share
# the same Whiskers/Elastic credentials. switch.sh swaps the active image.

EDR_VM_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../common.sh
source "$EDR_VM_DIR/../common.sh"

EDR_OEM_DIR="$EDR_VM_DIR/oem"
EDR_PRODUCTS=(elastic fibratus)

EDR_SSH_KEY="${EDR_SSH_KEY:-$SSH_KEY}"
EDR_SSH_PORT="${EDR_SSH_PORT:-2223}"
EDR_AGENT_PORT="${EDR_AGENT_PORT:-18080}"
EDR_CONSOLE_PORT="${EDR_CONSOLE_PORT:-8007}"

FIBRATUS_VERSION="${FIBRATUS_VERSION:-3.1.1}"
STACK_VERSION="${STACK_VERSION:-9.2.1}"

edr_product_valid() {
  case "$1" in
    elastic|fibratus) return 0 ;;
    *) return 1 ;;
  esac
}

edr_storage_dir() {
  printf '%s\n' "$MOUNT_POINT/edr-$1/storage"
}

edr_share_dir() {
  printf '%s\n' "$MOUNT_POINT/edr-$1/share"
}

edr_container_name() {
  printf 'litterbox-edr-%s\n' "$1"
}

edr_unit_name() {
  printf 'edr-%s.service\n' "$1"
}

edr_disk_path() {
  local dir
  dir="$(edr_storage_dir "$1")"
  if [ -f "$dir/data.qcow2" ]; then
    printf '%s\n' "$dir/data.qcow2"
    return 0
  fi
  if [ -f "$dir/data.img" ]; then
    printf '%s\n' "$dir/data.img"
    return 0
  fi
  return 1
}

edr_image_exists() {
  edr_disk_path "$1" >/dev/null 2>&1
}

# Create a product disk as a thin qcow2 overlay backed by the cached clean
# Windows image, plus the per-VM firmware/install state dockurr expects.
# Reusing the base guest's MAC keeps Windows on the same Private network
# profile with its OpenSSH firewall allow rule; each VM container has its own
# user-mode guest network, while containers share the lab bridge for
# inter-VM traffic.
clone_edr_image_from_base() {
  local product="$1" dir
  edr_product_valid "$product" || return 1
  dir="$(edr_storage_dir "$product")"
  create_windows_overlay "$dir"
}

ensure_edr_image() {
  local product="$1"
  edr_product_valid "$product" || return 1
  if edr_image_exists "$product"; then
    return 0
  fi
  if [ ! -s "$WINDOWS_CLEAN_IMAGE" ]; then
    echo "EDR VM image for '$product' is missing and the clean Windows base does not exist at $WINDOWS_CLEAN_IMAGE" >&2
    echo "restore the clean Windows qcow2 base image instead of downloading/reinstalling Windows" >&2
    return 1
  fi
  echo "creating $product EDR disk from clean Windows base: $WINDOWS_BASE_DIR" >&2
  clone_edr_image_from_base "$product"
}

active_edr_product() {
  local marker="$MOUNT_POINT/edr-active"
  if [ -f "$marker" ]; then
    local value
    value="$(tr -d '[:space:]' < "$marker")"
    if edr_product_valid "$value"; then
      printf '%s\n' "$value"
      return 0
    fi
  fi
  local product
  for product in "${EDR_PRODUCTS[@]}"; do
    if systemctl_user is-active --quiet "$(edr_unit_name "$product")" 2>/dev/null; then
      printf '%s\n' "$product"
      return 0
    fi
  done
  for product in "${EDR_PRODUCTS[@]}"; do
    if edr_image_exists "$product"; then
      printf '%s\n' "$product"
      return 0
    fi
  done
  printf 'elastic\n'
}

set_active_edr_product() {
  local product="$1"
  edr_product_valid "$product" || return 1
  mkdir -p "$MOUNT_POINT"
  printf '%s\n' "$product" > "$MOUNT_POINT/edr-active"
}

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
# Credentials/configs are shared from the common OEM directory; each product
# gets its own share directory and edr-backend marker.
stage_edr_share() {
  local backend="$1" share_dir="$2"
  mkdir -p "$share_dir"

  local whiskers
  if whiskers="$(resolve_whiskers_exe)"; then
    install -m 0755 "$whiskers" "$share_dir/Whiskers.exe"
  fi

  local asset
  for asset in enroll.cfg ca.crt fibratus.yml; do
    if [ -f "$EDR_OEM_DIR/$asset" ]; then
      install -m 0644 "$EDR_OEM_DIR/$asset" "$share_dir/$asset"
    fi
  done

  # Shared SSH scripts/config live in VM/oem/ to avoid duplication.
  for asset in configure-ssh.ps1 sshd_config; do
    if [ -f "$VM_DIR/oem/$asset" ]; then
      install -m 0644 "$VM_DIR/oem/$asset" "$share_dir/$asset"
    fi
  done
  stage_ssh_pubkey "$share_dir/ssh_authorized_keys"

  printf '%s\n' "$backend" > "$share_dir/edr-backend"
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
  local product="$1" timeout="${2:-600}"
  local deadline=$((SECONDS + timeout))
  while (( SECONDS < deadline )); do
    if ssh "${SSH_OPTS[@]}" -i "$EDR_SSH_KEY" -p "$EDR_SSH_PORT" \
      litterbox@127.0.0.1 'powershell -NoProfile -Command "exit 0"' \
      >/dev/null 2>&1; then
      return 0
    fi
    sleep 2
  done
  echo "timed out waiting for $product EDR guest SSH on 127.0.0.1:$EDR_SSH_PORT" >&2
  return 1
}

# Make one product the active EDR VM: enable its unit, disable/stop the other
# product's unit and remove its container (both use the same host ports).
activate_edr_product() {
  local product="$1"
  edr_product_valid "$product" || return 1
  set_active_edr_product "$product"

  local p unit
  for p in "${EDR_PRODUCTS[@]}"; do
    unit="$(edr_unit_name "$p")"
    if [ "$p" = "$product" ]; then
      systemctl_user enable "$unit" >/dev/null 2>&1 || true
    else
      systemctl_user disable "$unit" >/dev/null 2>&1 || true
      if systemctl_user is-active --quiet "$unit" 2>/dev/null; then
        echo "stopping $unit (shared EDR ports)" >&2
        systemctl_user stop "$unit" || true
      fi
      podman rm -f "$(edr_container_name "$p")" >/dev/null 2>&1 || true
    fi
  done
}

ensure_edr_vm_ready() {
  local product="$1" timeout="${2:-1800}"
  edr_product_valid "$product" || return 1
  local unit
  unit="$(edr_unit_name "$product")"

  if ! systemctl_user cat "$unit" >/dev/null 2>&1; then
    echo "unit $unit is not installed; run VM/install-services.sh" >&2
    return 1
  fi

  activate_edr_product "$product"

  if ! systemctl_user is-active --quiet "$unit" 2>/dev/null; then
    echo "starting $unit" >&2
    systemctl_user start "$unit"
  fi
  wait_for_edr_ssh "$product" "$timeout"
}

# Swap the active EDR VM. The target image must already exist on the storage
# disk; setup-<product>.sh creates it.
switch_edr_vm() {
  local product="$1"
  edr_product_valid "$product" || {
    echo "usage: $0 <elastic|fibratus>" >&2
    return 2
  }
  if ! edr_image_exists "$product"; then
    echo "EDR VM image for '$product' does not exist at $(edr_storage_dir "$product")" >&2
    echo "run VM/edr-vm/setup-$product.sh first" >&2
    return 1
  fi
  ensure_edr_vm_ready "$product" "${EDR_SWITCH_TIMEOUT:-600}"
  if [ -x "$REPO_DIR/VM/apply-profile.sh" ]; then
    "$REPO_DIR/VM/apply-profile.sh" "$product" >&2
  fi
  echo "active EDR VM: $product ($(edr_unit_name "$product"))"
}

# Push the current provisioning scripts to the guest and run install.ps1 for the requested backend.
run_edr_guest_install() {
  local product="$1" backend="$2" timeout="${3:-1800}"
  ensure_edr_vm_ready "$product" "$timeout"
  scp -O "${SSH_OPTS[@]}" -i "$EDR_SSH_KEY" -P "$EDR_SSH_PORT" \
    "$EDR_OEM_DIR/install.ps1" "litterbox@127.0.0.1:C:/OEM/install.ps1" >&2
  scp -O "${SSH_OPTS[@]}" -i "$EDR_SSH_KEY" -P "$EDR_SSH_PORT" \
    "$VM_DIR/oem/configure-ssh.ps1" "litterbox@127.0.0.1:C:/OEM/configure-ssh.ps1" >&2
  ssh "${SSH_OPTS[@]}" -i "$EDR_SSH_KEY" -p "$EDR_SSH_PORT" \
    litterbox@127.0.0.1 \
    "powershell -NoProfile -ExecutionPolicy Bypass -File C:\\OEM\\install.ps1 -Backend $backend"
}
