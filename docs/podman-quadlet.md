<!-- SPDX-License-Identifier: MPL-2.0 -->

# Podman Quadlet Deployment Guide

Joy Connect supports rootful and rootless container deployments on Linux via **Podman Quadlet** (`systemd` unit generation built into Podman >= 4.4). Quadlets let you manage `joy-connect-engine`, `joy-connect-designer`, `joy-connect-viewer`, and `joy-connect-mllp-proxy` as native `systemd` services while keeping each process isolated in its own non-root distroless container (`gcr.io/distroless/static-debian12:nonroot`).

Unit templates live under [deploy/quadlet/](../deploy/quadlet/).

---

## 1. Quick Start: All-in-One Container

For evaluations, labs, and single-box setups, the `all-in-one` distroless target runs `joy-connect-engine`, `joy-connect-designer`, and `joy-connect-viewer` inside one container (`ghcr.io/pjlammertyn/joy-connect-all-in-one:latest`):

```sh
podman run -d --name joy-connect \
  -p 8444:8444 -p 8445:8445 -p 6661:6661 \
  -e JOY_CONNECT_INSTALL_DEMOS=true \
  -v joy-connect-data:/var/lib/joy-connect:Z \
  ghcr.io/pjlammertyn/joy-connect-all-in-one:latest
```

Volume layout under `/var/lib/joy-connect`:
- `data/` (`0700`): SQLite databases (`joy-connect.db`, `audit.db`), Parquet archives, and encrypted blobs.
- `keys/` (`0700`): auto-generated `master.key` (kept strictly outside `data/`).
- `tls/` (`0700`): auto-generated internal CA, server certs, and mTLS BFF client certs (`CN=joy-connect-designer`, `CN=joy-connect-viewer`).
- `config/` (`0700`): generated `joy-connect.toml`, `designer.toml`, and `viewer.toml`.

Optional environment variables:

| Variable | Default | Purpose |
| --- | --- | --- |
| `JOY_CONNECT_ALLINONE_DIR` | `/var/lib/joy-connect` | Base persistent directory (`data/`, `keys/`, `tls/`, `config/`). |
| `JOY_CONNECT_CONFIG_DIR` | auto (`/etc/joy-connect` if complete) | Mount your own `{joy-connect,designer,viewer}.toml` files. |
| `JOY_CONNECT_MASTER_KEY` | — | Hex/base64 master key (switches `secrets.provider` to `"env"`). |
| `JOY_CONNECT_MASTER_KEY_FILE` | auto (`<base>/keys/master.key`) | External master key file (for example `/run/secrets/master.key`). |
| `JOY_CONNECT_TLS_HOSTS` | — | Comma-separated extra DNS names/IPs added to generated TLS cert SANs. |
| `JOY_CONNECT_DESIGNER_TLS_CERT` / `_KEY` | auto | Custom browser-facing TLS cert/key for Designer. |
| `JOY_CONNECT_VIEWER_TLS_CERT` / `_KEY` | auto | Custom browser-facing TLS cert/key for Viewer. |
| `JOY_CONNECT_EXPOSE_ENGINE` | `false` | Set `true` to bind Engine on `:8443` instead of `127.0.0.1:8443`. |
| `JOY_CONNECT_SCRIPT_SANDBOX` | `wasm` | Script sandbox mode: `wasm`, `inprocess`, or `subprocess`. |
| `JOY_CONNECT_LOG_LEVEL` / `_FORMAT` | `info` / `text` | Log level (`debug`/`info`/`warn`/`error`) and format (`text`/`json`). |
| `JOY_CONNECT_INSTALL_DEMOS` | `false` | Set `true` to install built-in demo flows once on first boot. |

> For **production**, migrate to the split-container Quadlet units below so Designer, Viewer, Engine, and `master.key` stay separated with `ReadOnly=true`, `DropCapability=ALL`, and independent origins.

---

## 2. Prerequisites & Split Image Build

- Podman >= 4.4 with `systemd` integration enabled.
- Either pull pre-built release OCI images or build them locally from the root [Containerfile](../Containerfile):

```sh
podman build --target all-in-one -t ghcr.io/pjlammertyn/joy-connect-all-in-one:latest .
podman build --target engine     -t ghcr.io/pjlammertyn/joy-connect-engine:latest .
podman build --target designer   -t ghcr.io/pjlammertyn/joy-connect-designer:latest .
podman build --target viewer     -t ghcr.io/pjlammertyn/joy-connect-viewer:latest .
podman build --target mllp-proxy -t ghcr.io/pjlammertyn/joy-connect-mllp-proxy:latest .
```

---

## 3. Master Key Custody with Podman Secrets

Per [docs/operations.md](operations.md), the encryption master key must remain outside `storage.data_dir`:

```sh
# Generate a random 32-byte key (never place inside /var/lib/joy-connect)
umask 0077
head -c 32 /dev/urandom | podman secret create joy_connect_master_key -
```

In `/etc/joy-connect/joy-connect.toml`, point `[secrets]` at the mounted secret:

```toml
[secrets]
provider = "file"
key_file = "/run/secrets/master.key"

[storage]
data_dir = "/var/lib/joy-connect"
```

---

## 4. Rootful vs Rootless Installation

### Rootful (system-wide ports such as MLLP `6661` / DICOM `104`, SELinux hosts)

```sh
sudo install -d -m 0750 /etc/joy-connect /etc/containers/systemd
sudo cp deploy/quadlet/*.network deploy/quadlet/*.volume deploy/quadlet/*.container /etc/containers/systemd/
sudo systemctl daemon-reload
sudo systemctl enable --now joy-connect-engine.service joy-connect-designer.service joy-connect-viewer.service
```

### Rootless (unprivileged user namespace)

```sh
mkdir -p ~/.config/containers/systemd
cp deploy/quadlet/*.network deploy/quadlet/*.volume deploy/quadlet/*.container ~/.config/containers/systemd/
# Rootless ports < 1024 require net.ipv4.ip_unprivileged_port_start or unprivileged ports (>= 1024).
loginctl enable-linger "$USER"
systemctl --user daemon-reload
systemctl --user enable --now joy-connect-engine.service joy-connect-designer.service joy-connect-viewer.service
```

Note on SELinux hosts (Fedora / RHEL / openSUSE): the `:Z` volume mount flag automatically applies private container MCS labels to `joy-connect-data` and read-only config files.

---

## 5. Network & mTLS Isolation

- Only `joy-connect-engine` mounts `joy-connect-data.volume` (`/var/lib/joy-connect`). `designer` and `viewer` have no storage volume and run with `ReadOnly=true`, `DropCapability=ALL`, and `NoNewPrivileges=true`.
- Inside `joy-connect.network`, Designer and Viewer connect to `https://joy-connect-engine:8442` using mTLS (`trusted_bff_certs`).
- Publish Designer (`8443`) and Viewer (`8444`) on separate hostnames or VLAN reverse proxies so RBAC, CSP, and session cookies remain origin-isolated.

---

## 6. Operations, Backups & Auto-Updates

- **Service status & logs:**
  ```sh
  systemctl status joy-connect-engine.service
  journalctl -u joy-connect-engine.service -f
  ```
- **Hot-reload TLS certificates without restarting:**
  ```sh
  systemctl reload joy-connect-engine.service
  ```
- **Online backup & audit chain verification:**
  ```sh
  podman exec joy-connect-engine /usr/local/bin/joy-connect-engine backup \
    --config /etc/joy-connect/joy-connect.toml \
    --out /var/lib/joy-connect/backups/$(date -u +%Y%m%dT%H%M%SZ)

  podman exec joy-connect-engine /usr/local/bin/joy-connect-engine audit verify \
    --config /etc/joy-connect/joy-connect.toml
  ```
- **Automatic digest-pinned image updates:** all `.container` units set `AutoUpdate=registry`. Enable `podman-auto-update.timer` (`systemctl enable --now podman-auto-update.timer`) for safe rollouts with automatic rollback on `/readyz` failure.
