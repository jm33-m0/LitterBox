#!/usr/bin/env bash
# Render the repo's systemd user units into ~/.config/systemd/user and enable them.
set -euo pipefail

# shellcheck source=common.sh
source "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/common.sh"

UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
mkdir -p "$UNIT_DIR"

unit_sources=(
  "$VM_DIR/litterbox-vm.service"
  "$VM_DIR/edr-vm/edr-elastic.service"
  "$VM_DIR/edr-vm/edr-fibratus.service"
  "$VM_DIR/elastic/elastic-stack.service"
)

# Remove the old single-EDR unit if present.
systemctl_user disable edr-vm.service >/dev/null 2>&1 || true
rm -f "$UNIT_DIR/edr-vm.service"

if [ "$#" -gt 0 ]; then
  enable_units=("$@")
else
  # Only one EDR product unit is enabled at a time: both publish the same
  # host ports and share Whiskers/Elastic credentials. The active product is
  # recorded in $MOUNT_POINT/edr-active (default: elastic).
  active_edr="elastic"
  if [ -f "$MOUNT_POINT/edr-active" ]; then
    value="$(tr -d '[:space:]' < "$MOUNT_POINT/edr-active")"
    case "$value" in
      elastic|fibratus) active_edr="$value" ;;
    esac
  fi
  enable_units=(litterbox-vm.service "edr-$active_edr.service" elastic-stack.service)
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
