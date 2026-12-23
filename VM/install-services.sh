#!/usr/bin/env bash
# Render the repo's systemd user units into ~/.config/systemd/user and enable them.
set -euo pipefail

# shellcheck source=common.sh
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/common.sh"

UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
mkdir -p "$UNIT_DIR"

unit_sources=(
  "$VM_DIR/litterbox-vm.service"
  "$VM_DIR/edr-vm/edr-vm.service"
  "$VM_DIR/elastic/elastic-stack.service"
)

if [ "$#" -gt 0 ]; then
  enable_units=("$@")
else
  enable_units=(litterbox-vm.service edr-vm.service elastic-stack.service)
fi

for src in "${unit_sources[@]}"; do
  name="$(basename "$src")"
  systemctl_user disable "$name" >/dev/null 2>&1 || true
  rm -f "$UNIT_DIR/$name"
  sed "s|@REPO_DIR@|$REPO_DIR|g" "$src" > "$UNIT_DIR/$name"
  chmod 0644 "$UNIT_DIR/$name"
done

systemctl_user daemon-reload

for name in "${enable_units[@]}"; do
  systemctl_user enable "$name" >/dev/null
done

echo "installed systemd user units from $VM_DIR"
for name in "${enable_units[@]}"; do
  echo "  enabled: $name"
done
