#!/usr/bin/env bash
# Foreground supervisor for the LitterBox Windows sandbox (litterbox-vm.service).
set -euo pipefail

# shellcheck source=common.sh
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/common.sh"

STORAGE_DIR="${SANDBOX_STORAGE_DIR:-$MOUNT_POINT/litterbox-vm/storage}"
SHARE_DIR="$VM_DIR/share"
RAM_SIZE="${RAM_SIZE:-5G}"
CPU_CORES="${CPU_CORES:-2}"
DISK_SIZE="${DISK_SIZE:-40G}"

ensure_storage_mount
mkdir -p "$STORAGE_DIR" "$SHARE_DIR/LitterBox"
stage_ssh_pubkey "$VM_DIR/oem/ssh_authorized_keys"

# Mirror the working tree into \\host.lan\Data so oem/install.ps1 installs this checkout.
rsync -a --delete \
  --exclude .git --exclude .venv-mcp --exclude __pycache__ --exclude '*.pyc' \
  --exclude VM/share \
  "$REPO_DIR/" "$SHARE_DIR/LitterBox/" || \
  echo "warning: failed to mirror $REPO_DIR into $SHARE_DIR/LitterBox" >&2

# A hard-killed previous run can leave the container behind; --rm only covers clean exits.
podman rm -f litterbox-windows >/dev/null 2>&1 || true

# QEMU passes container local time to -rtc base=localtime; match the guest's default PST zone.
exec podman run --rm \
  --name litterbox-windows \
  --sdnotify=conmon \
  --stop-timeout 120 \
  -e VERSION=10l \
  -e "RAM_SIZE=$RAM_SIZE" \
  -e "CPU_CORES=$CPU_CORES" \
  -e "DISK_SIZE=$DISK_SIZE" \
  -e NETWORK=user \
  -e USER_PORTS=1337,8080,22 \
  -e USERNAME=litterbox \
  -e PASSWORD=sandbox123 \
  -e BALLOONING=Y \
  -e "TZ=America/Los_Angeles" \
  -p 8006:8006 \
  -p 3389:3389/tcp \
  -p 3389:3389/udp \
  -p 1337:1337 \
  -p 8080:8080 \
  -p 2222:22 \
  --device /dev/kvm \
  -v "$STORAGE_DIR":/storage:Z \
  -v "$VM_DIR/oem":/oem:Z \
  -v "$SHARE_DIR":/data:Z \
  docker.io/dockurr/windows:latest
