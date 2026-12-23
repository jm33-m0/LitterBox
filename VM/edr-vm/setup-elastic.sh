#!/usr/bin/env bash
# Install or refresh Elastic Defend on the dedicated Elastic EDR Windows VM
# image ($MOUNT_POINT/edr-elastic) and generate the local `elastic` LitterBox
# profile.
#
# Idempotent: stages shared assets, runs oem/install.ps1 over SSH with
# -Backend elastic, and switches the active EDR VM to the Elastic image.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

PRODUCT="elastic"
PROFILE_NAME="elastic"
SHARE_DIR="$(edr_share_dir "$PRODUCT")"

ensure_storage_mount
ensure_edr_image "$PRODUCT"
"$SCRIPT_DIR/../elastic/bootstrap.sh"

stage_edr_share "$PROFILE_NAME" "$SHARE_DIR"
ensure_elastic_agent_zip "$SHARE_DIR"

run_edr_guest_install "$PRODUCT" "$PROFILE_NAME"

if [ -x "$REPO_DIR/VM/apply-profile.sh" ]; then
  "$REPO_DIR/VM/apply-profile.sh" "$PROFILE_NAME"
fi

echo "EDR guest Whiskers info:"
curl -fsS --max-time 10 "http://127.0.0.1:$EDR_AGENT_PORT/api/info"
printf '\n'
