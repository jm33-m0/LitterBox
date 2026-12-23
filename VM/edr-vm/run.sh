#!/usr/bin/env bash
# Foreground supervisor for the LitterBox EDR Windows guest (Elastic Defend or
# Fibratus + Whiskers), started by edr-vm.service. Same contract as ../run.sh:
# podman runs attached as the unit's main process, and the VM state lives on
# the secondary disk so a dead disk never lets QEMU fill the root filesystem.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

RAM_SIZE="${RAM_SIZE:-5G}"
CPU_CORES="${CPU_CORES:-2}"
DISK_SIZE="${DISK_SIZE:-40G}"

# Ports published on the host. LitterBox (in the other guest) reaches them
# through pasta as host.containers.internal:<port>:
#   18080 -> guest 8080   Whiskers agent (profile agent_url)
#   2223  -> guest 22     OpenSSH
#   8007  -> guest 8006   dockurr web console
ensure_storage_mount
mkdir -p "$EDR_STORAGE_DIR" "$EDR_SHARE_DIR"

# The guest pulls its enrollment material, Fibratus installer/config and
# Whiskers from \\host.lan\Data (this directory). Refreshing it on every boot
# keeps the guest in sync with the repo without rebuilding the install media.
backend=""
if [ -f "$EDR_OEM_DIR/backend" ]; then
  backend="$(tr -d '[:space:]' < "$EDR_OEM_DIR/backend")"
fi
stage_edr_share "$EDR_OEM_DIR" "$EDR_SHARE_DIR" "$backend"

# Fibratus MSI is the default backend. Keep a download failure non-fatal so an
# already-provisioned Elastic guest can still boot offline.
if ! ensure_fibratus_msi "$EDR_SHARE_DIR"; then
  echo "warning: could not stage Fibratus MSI" >&2
fi

# Elastic Agent is only staged/downloaded when Elastic enrollment is configured.
ensure_elastic_agent_zip "$EDR_SHARE_DIR"

# A hard-killed previous run can leave the container behind; --rm only covers
# clean exits.
podman rm -f litterbox-edr >/dev/null 2>&1 || true

exec podman run --rm \
  --name litterbox-edr \
  --sdnotify=conmon \
  --stop-timeout 120 \
  -e "RAM_SIZE=$RAM_SIZE" \
  -e "CPU_CORES=$CPU_CORES" \
  -e "DISK_SIZE=$DISK_SIZE" \
  -e NETWORK=user \
  -e USER_PORTS=22,8080 \
  -e USERNAME=litterbox \
  -e PASSWORD=sandbox123 \
  -e BALLOONING=Y \
  -e "TZ=America/Los_Angeles" \
  -p 8007:8006 \
  -p 2223:22 \
  -p 18080:8080 \
  --device /dev/kvm \
  -v "$EDR_STORAGE_DIR":/storage:Z \
  -v "$EDR_OEM_DIR":/oem:Z \
  -v "$EDR_SHARE_DIR":/data:Z \
  docker.io/dockurr/windows:latest
