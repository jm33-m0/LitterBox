#!/usr/bin/env bash
# Shared host-side helpers for VM scripts. Source this file; do not execute it.

VM_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd -- "$VM_DIR/.." && pwd)"

MOUNT_POINT="${MOUNT_POINT:-/run/media/r/storage}"
STORAGE_LABEL="${STORAGE_LABEL:-storage}"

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
