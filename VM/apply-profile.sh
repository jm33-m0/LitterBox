#!/usr/bin/env bash
# Push Config/edr_profiles/<name>.yml into the running sandbox guest and restart LitterBox.
set -euo pipefail

# shellcheck source=common.sh
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/common.sh"

name="${1:?usage: $0 <profile-name>}"
profile="$REPO_DIR/Config/edr_profiles/$name.yml"
script="$VM_DIR/oem/restart-litterbox.ps1"

if [ ! -f "$profile" ]; then
  echo "profile not found: $profile" >&2
  exit 1
fi

ssh_port="${SANDBOX_SSH_PORT:-2222}"

if ! ssh "${SSH_OPTS[@]}" -i "$SSH_KEY" -p "$ssh_port" \
  litterbox@127.0.0.1 'powershell -NoProfile -Command "exit 0"' >/dev/null 2>&1; then
  echo "warning: sandbox guest SSH is not reachable; profile written to $profile (apply it after the guest boots)" >&2
  exit 0
fi

# Only the active EDR product profile belongs in the sandbox. Leaving a
# previous product's YAML behind makes LitterBox advertise a profile whose EDR
# VM is not running, so detection plans dispatch to the wrong backend first.
ssh "${SSH_OPTS[@]}" -i "$SSH_KEY" -p "$ssh_port" \
  litterbox@127.0.0.1 \
  'powershell -NoProfile -Command "Remove-Item -Path C:\\LitterBox\\Config\\edr_profiles\\*.yml -Force -ErrorAction SilentlyContinue"'
scp -O "${SSH_OPTS[@]}" -i "$SSH_KEY" -P "$ssh_port" \
  "$profile" "litterbox@127.0.0.1:C:/LitterBox/Config/edr_profiles/$name.yml" >&2
scp -O "${SSH_OPTS[@]}" -i "$SSH_KEY" -P "$ssh_port" \
  "$script" "litterbox@127.0.0.1:C:/OEM/restart-litterbox.ps1" >&2

ssh "${SSH_OPTS[@]}" -i "$SSH_KEY" -p "$ssh_port" \
  litterbox@127.0.0.1 \
  'powershell -NoProfile -ExecutionPolicy Bypass -File C:\OEM\restart-litterbox.ps1'

echo "applied profile '$name' to the sandbox guest"
