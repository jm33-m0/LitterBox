#!/usr/bin/env bash
# Install or refresh Elastic Defend on the LitterBox EDR Windows guest.
#
# Runs elastic/bootstrap.sh (stack + profile + enrollment material), then
# pushes the updated provisioning script to the guest and runs it with
# -Backend elastic, and finally syncs the generated profile into the running
# LitterBox sandbox.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=lib.sh
source "$SCRIPT_DIR/lib.sh"

REPO_DIR="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
PROFILE_NAME="elastic"

ensure_storage_mount

"$SCRIPT_DIR/../elastic/bootstrap.sh"

stage_edr_share "$EDR_OEM_DIR" "$EDR_SHARE_DIR" "$PROFILE_NAME"
ensure_elastic_agent_zip "$EDR_SHARE_DIR"

run_edr_guest_install "$PROFILE_NAME"

if [ -x "$REPO_DIR/VM/apply-profile.sh" ]; then
  "$REPO_DIR/VM/apply-profile.sh" "$PROFILE_NAME"
fi

echo "EDR guest Whiskers info:"
curl -fsS --max-time 10 http://127.0.0.1:18080/api/info
printf '\n'
