# VM

Rootless-Podman lab for LitterBox: Windows sandbox (`litterbox-vm.service`), hot-swappable EDR guests (`edr-elastic.service` / `edr-fibratus.service`, one active at a time), and Elastic stack (`elastic-stack.service`).

## Usage

```bash
VM/install-services.sh          # install/enable systemd user units
VM/edr-vm/setup-elastic.sh      # create/refresh Elastic Defend EDR image
VM/edr-vm/setup-fibratus.sh     # create/refresh Fibratus EDR image
VM/edr-vm/switch.sh <product>   # swap active EDR VM (elastic|fibratus)
VM/apply-profile.sh <name>      # push Config/edr_profiles/<name>.yml to sandbox
```

## Configuration

- `MOUNT_POINT` (default `/run/media/r/storage`, `STORAGE_LABEL=storage`): stores `windows-base/windows-clean.qcow2`, per-VM qcow2 overlays (`litterbox-vm/`, `edr-elastic/`, `edr-fibratus/`), `edr-active`, and `elastic/`.
- `SSH_KEY` (default `~/.ssh/litterbox-vm_ed25519`): `${SSH_KEY}.pub` is staged into guests on boot.
- `Whiskers.exe`: placed in `VM/edr-vm/oem/Whiskers.exe` or auto-discovered from `Whiskers/dist/` or `Whiskers/target/*/release/`.
- Elastic secrets live in `VM/elastic/.env` (`ELASTIC_PASSWORD`, `KIBANA_PASSWORD`, `KIBANA_ENCRYPTION_KEY`); optional `EXTRA_SAN_IPS` adds SAN IPs during cert generation.

## Networking

The sandbox, active EDR guest, and Elastic stack share the rootless Podman bridge network `litterbox` (created on demand by `VM/common.sh`). Guests reach each other and the stack by container DNS name:

- LitterBox -> Whiskers: `http://edr-agent:8080` (the EDR container publishes `--network-alias edr-agent`)
- Elastic Agent -> Fleet: `https://fleet-server:8220`
- Elastic Agent -> Elasticsearch: `https://elasticsearch:9200`
- LitterBox -> Elasticsearch: `https://elasticsearch:9200`

Host-published ports remain for operator/debug access.

## Ports

| Host | Guest | Service |
|---|---|---|
| `1337` / `8080` | `1337` / `8080` | LitterBox Web UI / MCP (sandbox) |
| `2222` / `8006` | `22` / `8006` | Sandbox SSH / dockurr console |
| `18080` | `8080` | Whiskers agent (host debug; guests use `edr-agent:8080`) |
| `2223` / `8007` | `22` / `8006` | Active EDR SSH / dockurr console |
| `9200` / `5601` / `8220` | — | Elasticsearch / Kibana / Fleet Server |
