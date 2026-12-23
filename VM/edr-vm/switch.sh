#!/usr/bin/env bash
# Hot-swap the active EDR VM between the pre-provisioned product images.
#
# Usage: VM/edr-vm/switch.sh <elastic|fibratus>
#
# Both images share Whiskers/Elastic credentials and the same host ports, so
# only one EDR VM runs at a time. The target image must already exist; create
# it with setup-elastic.sh / setup-fibratus.sh.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

product="${1:-}"
if [ -z "$product" ]; then
  echo "usage: $0 <elastic|fibratus>" >&2
  exit 2
fi

ensure_storage_mount
switch_edr_vm "$product"
