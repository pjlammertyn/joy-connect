<!-- SPDX-License-Identifier: MPL-2.0 -->

# Podman Quadlet Deployment Guide

Joy Connect supports rootful and rootless container deployments on Linux via **Podman Quadlet** (`systemd` unit generation built into Podman >= 4.4). Quadlets let you manage `joy-connect-engine`, `joy-connect-designer`, `joy-connect-viewer`, and `joy-connect-mllp-proxy` as native `systemd` services while keeping each process isolated in its own non-root distroless container (`gcr.io/distroless/static-debian12:nonroot`).

Unit templates live under [deploy/quadlet/](../deploy/quadlet/).

---

## 1. Prerequisites & Image Build

- Podman >= 4.4 with `systemd` integration enabled.
- Either pull pre-built release OCI images or build them locally from the root [Containerfile](../Containerfile):

```sh
podman build --target engine     -t ghcr.io/pjlammertyn/joy-connect-engine:latest .
podman build --target designer   -t ghcr.io/pjlammertyn/joy-connect-designer:latest .
podman build --target viewer     -t ghcr.io/pjlammertyn/joy-connect-viewer:latest .
podman build --target mllp-proxy -t ghcr.io/pjlammertyn/joy-connect-mllp-proxy:latest .
```

---

## 2. Master Key Custody with Podman Secrets

Per `SPEC.md` §12.3 and `docs/operations.md`, the encryption master key must remain outside `storage.data_dir`:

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

## 3. Rootful vs Rootless Installation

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

## 4. Network & mTLS Isolation

- Only `joy-connect-engine` mounts `joy-connect-data.volume` (`/var/lib/joy-connect`). `designer` and `viewer` have no storage volume and run with `ReadOnly=true`, `DropCapability=ALL`, and `NoNewPrivileges=true`.
- Inside `joy-connect.network`, Designer and Viewer connect to `https://joy-connect-engine:8442` using mTLS (`trusted_bff_certs`).
- Publish Designer (`8443`) and Viewer (`8444`) on separate hostnames or VLAN reverse proxies so RBAC, CSP, and session cookies remain origin-isolated.

---

## 5. Operations, Backups & Auto-Updates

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
