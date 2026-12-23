#!/usr/bin/env bash
# Shared host-side helpers for VM scripts. Source this file; do not execute it.

VM_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd -- "$VM_DIR/.." && pwd)"

MOUNT_POINT="${MOUNT_POINT:-/run/media/r/storage}"
STORAGE_LABEL="${STORAGE_LABEL:-storage}"

# Cached clean Windows 11 disk (Windows + OpenSSH, no EDR/Whiskers). Every
# Windows VM disk is a thin qcow2 overlay backed by this image, so setup never
# has to re-download the Windows ISO or reinstall the guest OS.
WINDOWS_BASE_DIR="$MOUNT_POINT/windows-base"
WINDOWS_CLEAN_IMAGE="$WINDOWS_BASE_DIR/windows-clean.qcow2"

# Create a per-VM qcow2 overlay plus the dockurr boot/firmware state files.
# The backing path is relative to the overlay directory so the same disk works
# when $MOUNT_POINT is bind-mounted as /storage and windows-base as
# /windows-base inside the VM container.
create_windows_overlay() {
  local dir="$1" meta backing
  if [ ! -s "$WINDOWS_CLEAN_IMAGE" ]; then
    echo "clean Windows base image is missing: $WINDOWS_CLEAN_IMAGE" >&2
    return 1
  fi
  mkdir -p "$dir"
  if [ ! -f "$dir/data.qcow2" ]; then
    backing="$(realpath --relative-to="$dir" "$WINDOWS_CLEAN_IMAGE")"
    qemu-img create -f qcow2 -F qcow2 -b "$backing" "$dir/data.qcow2" >&2
  fi
  for meta in windows.base windows.boot windows.ver windows.rom windows.vars windows.mac; do
    if [ -f "$WINDOWS_BASE_DIR/$meta" ]; then
      install -m 0644 "$WINDOWS_BASE_DIR/$meta" "$dir/$meta"
    fi
  done
}

# Shared container LAN for the sandbox, active EDR guest and Elastic stack.
# Windows guests reach each other and the stack through this bridge network
# instead of host-published ports / host.containers.internal.
LAB_NETWORK="${LAB_NETWORK:-litterbox}"
EDR_AGENT_ALIAS="${EDR_AGENT_ALIAS:-edr-agent}"
EDR_AGENT_GUEST_PORT="${EDR_AGENT_GUEST_PORT:-8080}"

ensure_lab_network() {
  # Serialize concurrent starts from the sandbox/EDR/Elastic units.
  local lock="${XDG_RUNTIME_DIR:-/tmp}/litterbox-network.lock"
  (
    flock 9
    podman network create --ignore "$LAB_NETWORK" >/dev/null
  ) 9>"$lock"
}

SSH_KEY="${SSH_KEY:-$HOME/.ssh/litterbox-vm_ed25519}"
SSH_OPTS=(
  -o BatchMode=yes
  -o StrictHostKeyChecking=no
  -o UserKnownHostsFile=/dev/null
  -o LogLevel=ERROR
  -o ConnectTimeout=8
)

# Refuse to let QEMU write a 40 GB image into the root filesystem.
ensure_storage_mount() {
  if ! mountpoint -q "$MOUNT_POINT"; then
    udisksctl mount -b "/dev/disk/by-label/$STORAGE_LABEL" --no-user-interaction >/dev/null 2>&1 || true
  fi
  mountpoint -q "$MOUNT_POINT" || {
    echo "storage disk is not mounted at $MOUNT_POINT" >&2
    return 1
  }
  local device
  device="$(readlink -f "/dev/disk/by-label/$STORAGE_LABEL")"
  [[ "$(findmnt -no SOURCE --target "$MOUNT_POINT")" == "$device" ]] || {
    echo "$MOUNT_POINT is not on $device" >&2
    return 1
  }
}

# Non-interactive shells may need the session D-Bus instead of the private socket.
systemctl_user() {
  if [ -z "${SYSTEMCTL_FORCE_BUS:-}" ] && ! systemctl --user show-environment >/dev/null 2>&1; then
    export SYSTEMCTL_FORCE_BUS=1
  fi
  systemctl --user "$@"
}

# Copy the operator's SSH public key into a staging target if present.
stage_ssh_pubkey() {
  local dest="$1"
  local pub="${SSH_KEY}.pub"
  if [ -f "$pub" ]; then
    install -m 0644 "$pub" "$dest"
  fi
}
