# Package spec: `cmd/joy-connect-mllp-proxy` (MLLP-to-MLLP/TLS Client Proxy)

Parent: `SPEC.md` §1.1, §2.4, §7.1–7.2, §12.3.
Depends on: `internal/connector/mllp` (framing, TLS helpers) — see `mllp.md`.
Status: Draft v0.1. Behavioural contract; the tests in §8 are the acceptance criteria.

---

## 1. Purpose and scope

Many legacy healthcare sending applications (EHRs, LIS, RIS, modalities) speak plain MLLP over TCP and lack native TLS or mTLS support. `joy-connect-mllp-proxy` is a standalone, single-binary client tool installed on the **sending application's host** that wraps outbound plain MLLP sockets in TLS (with optional mTLS) before traffic leaves the host.

```mermaid
flowchart LR
  Sender["Sending application (plain MLLP)"]
  subgraph LocalHost["Sender host"]
    Proxy["joy-connect-mllp-proxy (127.0.0.1:port)"]
  end
  Server["Joy Connect server (MLLP over TLS / mTLS)"]

  Sender -- "Plain MLLP (loopback only)" --> Proxy
  Proxy -- "MLLP over TLS 1.2/1.3 (mTLS)" --> Server
```

### In scope
- Listen on `localhost` (`127.0.0.1` / `::1`) for plain MLLP TCP connections from the local sending application.
- Dial the remote **Joy Connect** MLLP listener over TLS 1.2/1.3 (with CA verification, optional mTLS client certificate, SNI, and optional SPKI/leaf SHA-256 pinning).
- Forward MLLP frames and return remote ACKs/NAKs back to the local sender (`mllp` framed mode by default; transparent `tcp` stream fallback).
- Support multi-tunnel TOML configuration (`mllp-proxy.toml`, preferred), `JOY_CONNECT_PROXY_*` env overrides, or single-tunnel CLI flags.
- Hot reload of client certificates and CA bundles without dropping the listener.
- Zero external runtime dependencies beyond the Go standard library and `internal/connector/mllp` (plus the repo's zero-transitive-dep TOML parser when using a config file); `CGO_ENABLED=0` static binary.

### Out of scope
- Local persistent message queueing or store-and-forward (the proxy is stateless and writes **no PHI to disk**; the sending application remains responsible for retry on disconnect/NAK).
- HL7 parsing, filtering, or transformation (done on the Joy Connect server).
- Inbound reverse-proxying from Joy Connect back to a local receiver (can be added later if needed).

---

## 2. Security invariants

1. **Loopback-only by default:** every tunnel `listen` address must resolve to loopback (`127.0.0.1`, `::1`, `localhost`). Binding to a non-loopback interface (e.g., `0.0.0.0`) is rejected at startup unless `allow_non_loopback: true` (or `--allow-non-loopback`) is explicitly set, which logs a persistent `WARN`.
2. **TLS mandatory upstream:** upstream connections always use TLS (`crypto/tls`, minimum TLS 1.2, TLS 1.3 preferred, secure cipher defaults per `mllp.md` §6.1). Plaintext upstream is not supported.
3. **Strict certificate verification by default:** server certificate chain and `server_name` (SNI) are verified against `tls.ca_file` (or system roots if unset). `tls.insecure_skip_verify` is rejected unless `tls.i_understand: true` is also set (logs a `WARN`).
4. **Optional mTLS and pinning:** supports client cert/key (`tls.cert_file`, `tls.key_file`) and leaf/SPKI SHA-256 pinning (`tls.pin_sha256`), matching `mllp.md` §6.2.
5. **No PHI in logs or disk:** payloads are never logged at any level and never persisted to disk. Core dumps disabled (`RLIMIT_CORE=0`, `GOTRACEBACK=none`). Only frame counts, byte sizes, connection events, and TLS metadata (version, cipher, peer CN/expiry) are logged.
6. **Key file permissions & Windows ACLs:** startup verifies `tls.key_file` is mode `0600` (or `0400`) on Unix and restricted via NTFS ACLs to the service account + Administrators/SYSTEM on Windows (refuses to start if world/group-readable).

---

## 3. Forwarding modes and connection lifecycle

### 3.1 Modes

| Mode | Behaviour | When to use |
|---|---|---|
| `mllp` (default) | Uses `internal/connector/mllp.FrameReader` and `WriteFrame` on both legs. Reads one complete frame from local sender, writes it to upstream TLS conn, reads the ACK frame (when `expect_ack: true`), writes ACK back to local sender. Enforces `max_message_size`, `receive_timeout`, `response_timeout`. | Standard MLLP senders (enables per-frame metrics, clean timeout handling, and desync protection). |
| `tcp` | Bidirectional `io.Copy` byte-stream forwarding after TLS handshake. Enforces `idle_timeout` and `connect_timeout` only. | Legacy senders that pipeline frames or use non-standard framing. |

### 3.2 Connection mapping and failure semantics

- **1:1 connection mapping:** each accepted local TCP connection opens one dedicated upstream TLS connection (dialed lazily on accept with `connect_timeout`, default 10 s). No cross-connection multiplexing, preserving strict per-connection message ordering.
- **Upstream dial failure:** if the upstream TLS dial fails on accept, the local connection is closed immediately (never silently accepted and black-holed) so the sender detects the outage and applies its own retry/queue logic.
- **Mid-flight error or timeout:** any read/write error or timeout on either leg closes **both** legs immediately. Never reuse an upstream connection after a partial frame or response timeout (prevents late ACKs from matching the wrong message, same invariant as `mllp.md` §5.2).
- **Connection limits:** `max_connections` per tunnel (default 100); excess local connections are accepted and immediately closed.
- **Graceful shutdown:** stop accepting new local connections; allow in-flight frames to finish (bounded by `stop_grace`, default 30 s), then close all sockets.

### 3.3 TLS hot reload

A background watcher polls `tls.cert_file`, `tls.key_file`, and `tls.ca_file` every 30 s (and reloads immediately on `SIGHUP` on Unix). New TLS configs are validated (keypair match, valid PEM) and swapped via an atomic `*tls.Config` pointer used for new upstream dials; invalid reloads keep the last working config and log an `ERROR`.

---

## 4. Configuration and CLI

### 4.1 CLI commands

```
joy-connect-mllp-proxy run   [--config mllp-proxy.toml] [single-tunnel flags]
joy-connect-mllp-proxy check [--config mllp-proxy.toml] [--test-tls]
joy-connect-mllp-proxy version
```

- `check`: validates config syntax, loopback rules, certificate/key files, and certificate expiry (warns if < 30 days). With `--test-tls`, performs a live TLS handshake against each configured upstream target and prints negotiated TLS version, cipher, server CN/SANs, and expiry without sending MLLP bytes.
- Single-tunnel flags (no TOML file required):
  `--listen 127.0.0.1:6661 --target joy-connect.example.org:6661 --ca ca.pem --cert client.crt --key client.key [--mode mllp|tcp] [--server-name ...] [--pin-sha256 ...]`
- Environment variable overrides: `JOY_CONNECT_PROXY_*` (e.g., `JOY_CONNECT_PROXY_CONFIG`, `JOY_CONNECT_PROXY_LOG_LEVEL`). TOML files are preferred for production.

### 4.2 Config file (`mllp-proxy.toml`)

```toml
[logging]
level  = "info"            # debug | info | warn | error
format = "json"            # json | text

[admin]
listen = "127.0.0.1:9109"  # optional; loopback-only /healthz and /metrics (Prometheus text)

[[tunnels]]
name               = "adt-out"
listen             = "127.0.0.1:6661"
target             = "joy-connect.example.org:6661"
mode               = "mllp"        # mllp (default) | tcp
allow_non_loopback = false
max_connections    = 100
max_message_size   = "16MiB"
connect_timeout    = "10s"
idle_timeout       = "5m"
receive_timeout    = "60s"
write_timeout      = "30s"
response_timeout   = "30s"
expect_ack         = true

[tunnels.framing]
start       = 0x0B
end1        = 0x1C
end2        = 0x0D
lenient_end = true

[tunnels.tls]
min_version          = "1.2"
ca_file              = "/etc/joy-connect-proxy/ca.pem"
cert_file            = "/etc/joy-connect-proxy/client.crt"
key_file             = "/etc/joy-connect-proxy/client.key"
server_name          = "joy-connect.example.org"
pin_sha256           = []
insecure_skip_verify = false
```

---

## 5. Observability

Optional loopback-only HTTP endpoint (`admin.listen`, disabled if unset):
- `GET /healthz`: returns `200 OK` when all tunnel listeners are bound (plus per-tunnel last upstream TLS status).
- `GET /metrics`: Prometheus text exposition (in-repo `internal/metrics`, labels `tunnel`):
  - `joyconnect_proxy_connections_open` (gauge)
  - `joyconnect_proxy_connections_total{result="accepted|rejected_max|upstream_failed|tls_failed"}` (counter)
  - `joyconnect_proxy_frames_forwarded_total{dir="out|ack"}` (counter, `mllp` mode)
  - `joyconnect_proxy_bytes_total{dir="out|in"}` (counter)
  - `joyconnect_proxy_frame_errors_total{kind}` (counter)
  - `joyconnect_proxy_ack_latency_seconds` (histogram, `mllp` mode)
  - `joyconnect_proxy_tls_handshake_seconds` (histogram)
  - `joyconnect_proxy_tls_cert_expiry_timestamp_seconds{role="client|ca"}` (gauge)

---

## 6. Packaging and deployment

- Built as a separate static binary (`CGO_ENABLED=0`) alongside `joy-connect` for `linux/amd64`, `linux/arm64`, `windows/amd64`, `darwin/arm64`, with SBOM and signatures.
- Shipped with an example `systemd` unit (Linux) and Windows Service installation instructions (`sc.exe` / native Windows service wrapper via `golang.org/x/sys/windows/svc` or equivalent within the dependency budget).

---

## 7. Package layout

```
cmd/joy-connect-mllp-proxy/   main, CLI flags, config loader, service entrypoint
internal/mllpproxy/           tunnel listener, mllp/tcp forwarder, TLS hot-reload, metrics
```

Reuses `internal/connector/mllp` (`FrameReader`, `WriteFrame`, TLS verification helpers) and `internal/metrics` — no duplicated framing or TLS logic.

---

## 8. Tests and acceptance criteria

1. **Loopback enforcement:** non-loopback `listen` rejected unless `allow_non_loopback: true`; IPv4 (`127.0.0.1`) and IPv6 (`::1`) accepted.
2. **End-to-end MLLP → TLS → Joy Connect:** plain MLLP sender → proxy (`mllp` mode and `tcp` mode) → `internal/connector/mllp` TLS/mTLS listener → ACK returned intact, 1,000 sequential messages + 20 concurrent connections under `-race`.
3. **TLS matrix (via `internal/testpki`):** TLS 1.2/1.3, mTLS valid/missing/wrong-CA client cert, expired/wrong-SAN server cert rejected, SPKI pin match/mismatch, `insecure_skip_verify` requires `i_understand`, cert hot reload without dropping listener.
4. **Failure & desync safety:** upstream closed mid-frame → local connection closed; `response_timeout` → both legs closed, no late ACK delivered to next message; upstream unreachable → local connection closed immediately.
5. **No PHI leak:** canary payload string never appears in proxy logs at any level.
6. **CLI `check --test-tls`:** exits 0 on valid TLS target, non-zero on expired/untrusted/unreachable target.
7. **Acceptance:** all tests green under `-race`; static `CGO_ENABLED=0` binary builds cleanly without adding direct dependencies beyond the SPEC §2.2 budget.
