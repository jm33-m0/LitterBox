# VM

Rootless-Podman lab infrastructure for LitterBox: Windows sandbox (`litterbox-vm.service`), optional EDR guest (`edr-vm.service`: Fibratus or Elastic Defend + Whiskers), and optional Elastic stack (`elastic-stack.service`).

## Usage

```bash
VM/install-services.sh          # install/enable systemd user units
VM/edr-vm/setup-fibratus.sh     # provision Fibratus EDR guest (default)
VM/edr-vm/setup-elastic.sh      # bootstrap Elastic stack + Defend guest
VM/apply-profile.sh <name>      # push Config/edr_profiles/<name>.yml to sandbox
```

## Configuration

- `MOUNT_POINT` (default `/run/media/r/storage`, label `STORAGE_LABEL=storage`): disk holding VM images and Elastic data; supervisors refuse to start if unmounted.
- `SSH_KEY` (default `~/.ssh/litterbox-vm_ed25519`): `${SSH_KEY}.pub` is staged into guests on boot for key-only SSH (sandbox `:2222`, EDR `:2223`).
- `Whiskers.exe`: placed in `VM/edr-vm/oem/Whiskers.exe` or auto-discovered from `Whiskers/dist/` or `Whiskers/target/*/release/`.
- Elastic stack secrets live in `VM/elastic/.env` (`ELASTIC_PASSWORD`, `KIBANA_PASSWORD`, `KIBANA_ENCRYPTION_KEY`); optional `EXTRA_SAN_IPS` adds extra SAN IPs during cert generation.

## Ports

| Host | Guest | Service |
|---|---|---|
| `1337` / `8080` | `1337` / `8080` | LitterBox Web UI / MCP (sandbox) |
| `2222` / `8006` | `22` / `8006` | Sandbox SSH / dockurr console |
| `18080` | `8080` | Whiskers agent (EDR guest) |
| `2223` / `8007` | `22` / `8006` | EDR SSH / dockurr console |
| `9200` / `5601` / `8220` | — | Elasticsearch / Kibana / Fleet Server |
