#!/usr/bin/env bash
# Foreground supervisor for one LitterBox EDR Windows guest image
# (edr-elastic.service or edr-fibratus.service). Same contract as ../run.sh:
# podman runs attached as the unit's main process, and the VM state lives on
# the secondary disk so a dead disk never lets QEMU fill the root filesystem.
#
# Usage: run.sh <elastic|fibratus>
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

PRODUCT="${1:-${EDR_PRODUCT:-}}"
if [ -z "$PRODUCT" ]; then
  PRODUCT="$(active_edr_product)"
fi
if ! edr_product_valid "$PRODUCT"; then
  echo "unknown EDR product: $PRODUCT (expected elastic or fibratus)" >&2
  exit 2
fi

STORAGE_DIR="$(edr_storage_dir "$PRODUCT")"
SHARE_DIR="$(edr_share_dir "$PRODUCT")"
CONTAINER="$(edr_container_name "$PRODUCT")"

RAM_SIZE="${RAM_SIZE:-5G}"
CPU_CORES="${CPU_CORES:-2}"
DISK_SIZE="${DISK_SIZE:-40G}"

# Ports published on the host for operator/debug access. LitterBox talks to
# this guest over the shared container LAN (alias $EDR_AGENT_ALIAS, guest port
# 8080), not through host.containers.internal:
#   18080 -> guest 8080   Whiskers agent (host-published debug port)
#   2223  -> guest 22     OpenSSH
#   8007  -> guest 8006   dockurr web console
ensure_storage_mount
ensure_lab_network
ensure_edr_image "$PRODUCT"
mkdir -p "$STORAGE_DIR" "$SHARE_DIR"

# The guest pulls its enrollment material, Fibratus installer/config and
# Whiskers from \\host.lan\Data (this directory). Refreshing it on every boot
# keeps the guest in sync with the repo without rebuilding the install media.
stage_edr_share "$PRODUCT" "$SHARE_DIR"

# Fibratus MSI is only needed by the Fibratus image. Keep a download failure
# non-fatal so an already-provisioned guest can still boot offline.
if [ "$PRODUCT" = "fibratus" ]; then
  if ! ensure_fibratus_msi "$SHARE_DIR"; then
    echo "warning: could not stage Fibratus MSI" >&2
  fi
fi

# Elastic Agent is only staged/downloaded for the Elastic image.
if [ "$PRODUCT" = "elastic" ]; then
  ensure_elastic_agent_zip "$SHARE_DIR"
fi

# A hard-killed previous run can leave the container behind; --rm only covers
# clean exits. Both product images share host ports, so never leave the other
# product's container running.
for other in "${EDR_PRODUCTS[@]}"; do
  [ "$other" = "$PRODUCT" ] && continue
  podman rm -f "$(edr_container_name "$other")" >/dev/null 2>&1 || true
done
podman rm -f "$CONTAINER" >/dev/null 2>&1 || true

# qcow2 overlays reference the clean base by relative path; expose the base
# at /windows-base so ../../windows-base resolves inside the container.
volume_args=()
if [ -s "$WINDOWS_CLEAN_IMAGE" ]; then
  volume_args+=(-v "$WINDOWS_BASE_DIR":/windows-base:ro,z)
fi

exec podman run --rm \
  --name "$CONTAINER" \
  --sdnotify=conmon \
  --stop-timeout 120 \
  -e "RAM_SIZE=$RAM_SIZE" \
  -e "CPU_CORES=$CPU_CORES" \
  --network "$LAB_NETWORK" \
  --network-alias "$EDR_AGENT_ALIAS" \
  -e "DISK_SIZE=$DISK_SIZE" \
  -e NETWORK=user \
  -e "PASST_OPTS=-S dns.podman" \
  -e USER_PORTS=22,8080 \
  -e "USERNAME=${VM_USERNAME:-litterbox}" \
  -e "PASSWORD=${VM_PASSWORD:-sandbox123}" \
  -e BALLOONING=Y \
  -e "TZ=America/Los_Angeles" \
  -p "$EDR_CONSOLE_PORT:8006" \
  -p "$EDR_SSH_PORT:22" \
  -p "$EDR_AGENT_PORT:8080" \
  --device /dev/kvm \
  -v "$STORAGE_DIR":/storage:Z \
  -v "$EDR_OEM_DIR":/oem:Z \
  -v "$SHARE_DIR":/data:z \
  "${volume_args[@]}" \
  docker.io/dockurr/windows:latest
