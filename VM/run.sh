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
VERSION="${VERSION:-win11}"

ensure_lab_network

ensure_storage_mount
if [ ! -f "$STORAGE_DIR/data.qcow2" ] && [ ! -f "$STORAGE_DIR/data.img" ]; then
  create_windows_overlay "$STORAGE_DIR"
fi
if [ ! -f "$STORAGE_DIR/data.qcow2" ] && [ -f "$STORAGE_DIR/data.img" ]; then
  echo "warning: using legacy raw sandbox disk $STORAGE_DIR/data.img (not backed by $WINDOWS_CLEAN_IMAGE)" >&2
fi
mkdir -p "$STORAGE_DIR" "$SHARE_DIR/LitterBox"
stage_ssh_pubkey "$VM_DIR/oem/ssh_authorized_keys"

# Mirror the working tree into \\host.lan\Data so oem/install.ps1 installs this checkout.
# Build artifacts, runtime secrets, and host VM assets are not part of the guest.
rsync -a --delete \
  --exclude .git --exclude .venv-mcp --exclude __pycache__ --exclude '*.pyc' \
  --exclude VM/share --exclude Whiskers/target --exclude Whiskers/dist \
  --exclude VM/elastic/.env --exclude VM/edr-vm/oem --exclude VM/oem/ssh_authorized_keys \
  --exclude '*.diff' --exclude '*.patch' --exclude '*.log' \
  "$REPO_DIR/" "$SHARE_DIR/LitterBox/" || \
  echo "warning: failed to mirror $REPO_DIR into $SHARE_DIR/LitterBox" >&2

# A hard-killed previous run can leave the container behind; --rm only covers clean exits.
podman rm -f litterbox-windows >/dev/null 2>&1 || true

# qcow2 overlays reference the clean base by relative path; expose the base
# at /windows-base so ../../windows-base resolves inside the container.
volume_args=()
if [ -s "$WINDOWS_CLEAN_IMAGE" ]; then
  volume_args+=(-v "$WINDOWS_BASE_DIR":/windows-base:ro,z)
fi

# QEMU passes container local time to -rtc base=localtime; match the guest's default PST zone.
exec podman run --rm \
  --name litterbox-windows \
  --sdnotify=conmon \
  --stop-timeout 120 \
  -e "VERSION=$VERSION" \
  -e "RAM_SIZE=$RAM_SIZE" \
  -e "CPU_CORES=$CPU_CORES" \
  --network "$LAB_NETWORK" \
  -e "DISK_SIZE=$DISK_SIZE" \
  -e NETWORK=user \
  -e "PASST_OPTS=-S dns.podman" \
  -e USER_PORTS=1337,8080,22 \
  -e "USERNAME=${VM_USERNAME:-litterbox}" \
  -e "PASSWORD=${VM_PASSWORD:-sandbox123}" \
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
  -v "$SHARE_DIR":/data:z \
  "${volume_args[@]}" \
  docker.io/dockurr/windows:latest
