# Package spec: `internal/connector/mllp`

Parent: `SPEC.md` §3.2 (ACK policy), §6 (Connector SPI), §7.1 (listener), §7.1.1 (TLS), §7.2 (sender).
Companion client tool: `mllp-proxy.md` (`joy-connect-mllp-proxy`, localhost plain MLLP → MLLP/TLS client wrapper for legacy senders).
Depends on: `internal/datatype/hl7v2` (ACK building, `MSH-10` correlation) — see `hl7v2.md`.
Status: Draft v0.1. Behavioural contract; the tests in §11 are the acceptance criteria.

---

## 1. Scope

In scope: MLLP (a.k.a. LLP, "Minimal Lower Layer Protocol") framing, a TCP/TLS **listener** (source connector) and **sender** (destination connector), ACK handling, TLS configuration and hot reload, timeouts, limits, metrics and error taxonomy.

Out of scope: HL7 semantics beyond ACK correlation (done in `hl7v2`), MLLP v2 / HL7 "hybrid" framings with length prefixes, transport over non-TCP, UTF-16 payloads (see §3.4).

Dependencies: standard library only (`net`, `crypto/tls`, `crypto/x509`, `bufio`, `context`, `sync`, `time`).

---

## 2. Framing

### 2.1 Frame format

```
<SB> payload <EB> <CR>
0x0B  …bytes…  0x1C  0x0D
```

Default constants: `SB=0x0B`, `EB=0x1C`, `CR=0x0D`. All three are configurable (`framing.start/end1/end2`) for non-conformant peers; the three values must be distinct and none may be `0x0A` or printable ASCII (validated on flow save).

### 2.2 Payload rules

- Payload is opaque bytes. The framer neither parses nor modifies it; charset handling is done by the caller.
- A payload must not contain the `SB` or `EB` byte. The **writer** rejects such payloads with `ErrPayloadContainsFrameByte` (no escaping exists in MLLP). UTF-8 and single-byte charsets are safe because UTF-8 multi-byte sequences use only bytes ≥ 0x80. UTF-16/32 are unsupported (`ErrUnsupportedCharset` at flow validation).
- An empty payload (`SB EB CR`) is a valid frame; the listener answers per ACK policy with a NAK (`AR`, text "empty message"), the sender never produces one.
- Payload ends with `\r` in typical HL7 (segment terminator); the framer does not add or remove it.

### 2.3 Go API

```go
package mllp

type Framing struct {
    Start, End1, End2 byte  // defaults 0x0B, 0x1C, 0x0D
    MaxFrameSize      int   // default 16 MiB; payload bytes
    LenientEnd        bool  // accept EB not followed by CR (§2.5)
    OnUnexpectedStart UnexpectedStart // Resync (default) | Error
}

type FrameEvent struct{ Kind EventKind; Bytes int; Detail string } // Garbage, Resync, LenientEnd, Whitespace

type FrameReader struct{ /* bufio.Reader + state machine */ }

func NewFrameReader(r io.Reader, f Framing, onEvent func(FrameEvent)) *FrameReader
// Next blocks until a complete frame is read. The returned slice is owned by the caller.
// Errors: io.EOF (clean end between frames), ErrIncompleteFrame (EOF/error inside a frame, wraps cause),
//         ErrFrameTooLarge, net errors (timeouts via deadline), ErrProtocol (strict mode).
func (r *FrameReader) Next() ([]byte, error)

func WriteFrame(w io.Writer, f Framing, payload []byte) error // single Write call (header+payload+trailer) to avoid TCP fragmentation delays
```

`WriteFrame` assembles `SB payload EB CR` in a pooled buffer and performs **one** `Write` (avoids Nagle/delayed-ACK stalls); `TCP_NODELAY` is also enabled on all connections (Go default).

### 2.4 Reader state machine

States: `Idle`, `InFrame`, `AfterEnd1`.

| State | Input byte | Action | Next |
|---|---|---|---|
| Idle | `SB` | start new payload buffer | InFrame |
| Idle | `0x0A`, `0x0D`, `0x20`, `0x00` | silently skip (peers often send CR/LF between frames) | Idle |
| Idle | other | count as garbage (emit `Garbage` event once per run, with byte count) and skip | Idle |
| InFrame | `End1` | — | AfterEnd1 |
| InFrame | `SB` | **Resync** (default): discard partial payload, emit `Resync` event, start a new payload; **Error** mode: return `ErrProtocol` | InFrame / — |
| InFrame | other | append; if `len > MaxFrameSize` → `ErrFrameTooLarge` | InFrame |
| AfterEnd1 | `End2` | frame complete → return payload | Idle |
| AfterEnd1 | `SB` and `LenientEnd` | frame complete (missing `End2`), emit `LenientEnd`, re-process `SB` as start of next frame | InFrame |
| AfterEnd1 | other and `LenientEnd` | frame complete, emit `LenientEnd`, re-process byte in Idle | Idle |
| AfterEnd1 | other and not `LenientEnd` | `ErrProtocol` ("EB not followed by CR") | — |
| any | EOF | in Idle → `io.EOF`; in InFrame/AfterEnd1 → `ErrIncompleteFrame` (partial payload discarded, never delivered) | — |

Properties required of the implementation:

1. **Chunking independence:** the sequence of frames returned is identical for any partition of the input byte stream into reads (including 1 byte at a time).
2. **No partial delivery:** a frame is returned only after `End2` (or lenient end).
3. **Bounded memory:** at most `MaxFrameSize + O(1)` bytes buffered per connection; the buffer is released/reset after each frame (no unbounded growth from many small frames).
4. Garbage between frames never produces a frame and never grows memory.

### 2.5 Lenient end

Some senders omit the trailing `CR` after `EB`, or send `EB` followed immediately by `LF`. With `LenientEnd` (default **true** for the listener, **false** for strictness testing) these are accepted; the event is counted in `joyconnect_mllp_lenient_frames_total`.

---

## 3. Common connection behaviour

### 3.1 Timeouts (Go `net.Conn` deadlines)

| Setting | Applies | Mechanism |
|---|---|---|
| `idle_timeout` (listener) | between frames (state Idle) | `SetReadDeadline(now+idle)` before each `Next` start; `0` = none |
| `receive_timeout` (listener) | from first byte of a frame until complete | deadline re-armed on frame start (first `SB`); on expiry close connection, event `receive_timeout` |
| `write_timeout` | each frame write | `SetWriteDeadline` |
| `connect_timeout` (sender) | dial + TLS handshake | `net.Dialer{Timeout}` + handshake context |
| `response_timeout` (sender) | after the frame is written until an ACK frame is fully read | deadline |

The reader exposes a hook so the owner can re-arm deadlines on state transitions (`OnFrameStart func()`).

### 3.2 TCP options

`TCP_NODELAY` on; keepalive enabled with `keepalive` period (default 30 s; `net.Dialer.KeepAlive` / `ListenConfig.KeepAlive`); `SO_REUSEADDR` default; no custom buffer sizes in v1.

### 3.3 Error taxonomy

| Error | Meaning | Listener action | Sender action |
|---|---|---|---|
| `ErrFrameTooLarge` | payload > `MaxFrameSize` | NAK `AR`/`AE` if still writable, then close | n/a (ACK too large → treat as failed attempt, retryable=false) |
| `ErrProtocol` | framing violation (strict) | log, close | close, attempt failed (retryable) |
| `ErrIncompleteFrame` | EOF/reset mid-frame | close; message **not** processed | close; attempt failed (retryable) |
| timeouts | see §3.1 | close | attempt failed (retryable) |
| TLS errors | handshake/verification failures | close, count by reason | connect failure (retryable unless certificate verification error → `retryable=true` but alert after N) |

### 3.4 Charset

MLLP carries bytes. The connector setting `charset` (default UTF-8; also ISO-8859-1, windows-1252) is applied **outside** the framer: inbound bytes are transcoded to UTF-8 for the engine (RAW content is stored as received bytes plus the charset name); outbound ENCODED content is transcoded back. If `charset_from_msh18` is enabled, the listener decodes `MSH-18` after a first byte-transparent parse and re-labels accordingly. Transcoding failures → NAK `AR` with text; the original bytes are retained in RAW.

---

## 4. Listener (source connector)

### 4.1 Lifecycle

```
Start(ctx, cfg, sink):
  validate cfg
  ln := net.ListenConfig{KeepAlive}.Listen("tcp", addr)   // tls.NewListener(ln, tlsConfig) if tls.enabled
  go acceptLoop
Stop(ctx):
  close listener (no new connections)
  signal connections: finish the in-flight frame, then close (grace = ctx deadline)
  wait for handlers; force-close after deadline
```

Accept loop:

- `max_connections` (default 100): connection counter with a semaphore; when full, the new connection is accepted and **immediately closed** (counted `rejected_total{reason="max_conns"}`), never left hanging.
- `allowed_cidrs`: checked right after accept (before TLS handshake); rejected → close, `reason="cidr"`.
- Accept errors that are `net.ErrClosed` end the loop; temporary errors back off 5 ms → 1 s exponential.
- One goroutine per connection; panics are recovered and logged, the connection closed.

### 4.2 Per-connection loop

```
for {
    frame, err := reader.Next()          // honours idle/receive timeouts
    if err: classify (§3.3); close; return
    resp, err := sink.Dispatch(ctx, InboundMessage{Raw: frame, SourceMap: {...}})
    write response frame (if any) within write_timeout
}
```

- **Sequential request/response per connection** (no pipelining): the next frame is not read until the ACK for the previous one has been written. A client that pipelines frames just has them buffered in the socket; ordering is preserved. This is the documented behaviour (SPEC §7.1).
- Backpressure: if the pipeline's bounded queue is full, `Dispatch` blocks; the connection simply stops reading. Receive/idle timeouts do **not** run while blocked in `Dispatch`.
- On graceful stop, the connection finishes the current message (including ACK write), then closes.

### 4.3 ACK policy interplay (SPEC §3.2)

The connector decides **what to answer**, the engine decides **when it may answer**:

| Situation | Response |
|---|---|
| `Dispatch` returns an ACK string (policy-specific timing) | Write it as one frame |
| `Dispatch` returns "accepted" with no ACK body | Build `AA`/`CA` via `hl7v2.BuildACK` from the parsed original |
| Payload unparseable as HL7 (`ErrNoMSH` etc.) | `hl7v2.BuildFallbackNAK(raw, err)` with code `AR` (or `AE` per `nak_on_error`) |
| Script/pipeline error under `AFTER_SOURCE_PROCESSING` / `AFTER_ALL_DESTINATIONS` | `AE` with error text (text is generic by default; detailed text only if `ack_error_detail = true`, because it may leak internals) |
| Engine shutting down / overloaded (`ErrBusy`) | `AE`/`AR` with text "temporarily unavailable" so the sender retries, and the connection stays open |
| `expect_ack = false` source setting | No response frame written |

ACK mode: `original` (`AA/AE/AR`), `enhanced` (`CA/CE/CR`), or `auto` (enhanced iff the original `MSH-15`/`MSH-16` is non-empty). Charset and framing of the ACK = those of the connector.

### 4.4 `sourceMap` entries

`remote_addr`, `remote_port`, `local_addr`, `local_port`, `connection_id` (per-connection ULID), `frame_seq` (1-based per connection), `tls` (`true/false`), `tls_version` (`TLS1.2`/`TLS1.3`), `tls_cipher`, `tls_peer_cn`, `tls_peer_san` (comma-joined), `tls_peer_sha256` (hex fingerprint of the leaf), `received_ns`.

### 4.5 Limits and abuse protection

- `max_message_size` (default 16 MiB) enforced by the framer.
- Slow-loris: `receive_timeout` bounds time to complete a frame (recommended 30–60 s in production; default 0 = disabled to remain compatible, with a GUI warning when exposed beyond private CIDRs).
- Max connections per source IP (`max_conns_per_ip`, default 0 = unlimited).
- A connection that produces `consecutive_errors` (default 5) framing errors/garbage runs is closed.

---

## 5. Sender (destination connector)

### 5.1 Connection model

- `max_connections` (default 1) = number of queue worker threads (SPEC §8.11); each worker owns **at most one** TCP connection and sends **one frame at a time** (strict request/response; no pipelining).
- `keep_connection = true` (default): connection reused across messages; `false`: connect per message.
- Lazy connect on first send; reconnect on any error with exponential backoff `initial_delay 1 s → max_delay 60 s` (+ jitter) for **connection establishment** only; message-level retry policy is the queue's (SPEC §8.11).
- Idle connections with `keep_connection` are closed after `idle_close` (default 5 min) to cope with middleboxes dropping state.

### 5.2 Send algorithm

```
Send(ctx, out):
  conn := ensureConnected(ctx)                   // dial (+TLS) with connect_timeout
  WriteFrame(conn, framing, out.Payload)         // write_timeout
  if !expect_ack: return Response{}, nil
  resp := FrameReader.Next()                     // response_timeout
  validate ACK (§5.3)
```

- Any error after the frame has (possibly) been written but before a valid ACK is read **closes the connection** and returns a retryable `SendError`. Reusing such a connection could desynchronize requests and responses (a late ACK would be read as the answer to the next message). **Consequence:** at-least-once; the receiver may see a duplicate — documented (SPEC §3.7).
- The engine's `message_id`/`connector_id` are made available to the template (`${message.id}`), so receivers can deduplicate if they support it.

### 5.3 ACK validation and correlation

1. Parse the response with `hl7v2.Parse` (lenient). If it is not parseable → attempt failed (retryable per `on_garbage_ack`: `retry` default | `error`).
2. Locate `MSA` (first one). Missing `MSA` → treated as invalid ACK (same policy as above).
3. **Correlation:** `MSA-2` must equal the sent `MSH-10`. `strict` (default): mismatch → close connection, attempt failed, retryable. `lenient`: accept with a warning event and metric.
4. Map `MSA-1`:

| Code | Default outcome | Configurable |
|---|---|---|
| `AA`, `CA` | `SENT` | — |
| `AE`, `CE` | `ERROR` retryable (receiver says application error; often transient) | `on_ae: retry | error | sent` |
| `AR`, `CR` | `ERROR` non-retryable | `on_ar: retry | error | sent` |
| other/empty | invalid ACK | `on_garbage_ack` |

5. The full ACK bytes are stored as the `RESPONSE` content stage; `MSA-1`, `MSA-2`, `MSA-3` and `ERR` text are also available to the response transformer via `resp:get(...)` (SPEC §5.2).

### 5.4 Payload

Template default `${message.toString()}`. The sender transcodes to the configured charset, verifies the payload contains no `SB`/`EB` byte (`ErrPayloadContainsFrameByte` → non-retryable `ERROR`), and enforces `max_message_size`.

### 5.5 Health

`Health()` reports `connected`, `last_success`, `last_error`, `consecutive_failures`, `current_backoff`. The destination is shown as degraded after 3 consecutive connect failures.

---

## 6. TLS

All TLS uses `crypto/tls`; no third-party code.

### 6.1 Server (listener) configuration

| Property | Default | Notes |
|---|---|---|
| `tls.enabled` | `true` (Designer default) | Go struct zero-value remains `false` for legacy flows without a `tls` block; new Designer connectors default to `true` via radio button and display a security warning when disabled |
| `tls.cert_ref` / `tls.key_ref` | — | PEM from secret store, file, or GUI upload; chain supported |
| `tls.min_version` | `1.2` | allowed `1.2`, `1.3`; `1.0/1.1` not offered |
| `tls.max_version` | `1.3` | |
| `tls.cipher_suites` | Go secure defaults | applies to TLS 1.2 only; CBC-SHA1, RC4, 3DES never configurable |
| `tls.client_auth` | `none` | `none` \| `request` \| `require` (maps to `NoClientCert`, `VerifyClientCertIfGiven`, `RequireAndVerifyClientCert`) |
| `tls.client_ca_ref` | — | PEM bundle; required for `require` |
| `tls.allow_peers` | empty | list of `{cn}`, `{san}` or `{sha256}` matchers; empty = any verified peer |
| `tls.alpn` | none | not used |

Implementation notes:

- `tls.Config.GetConfigForClient` returns the **current** config snapshot (atomic pointer) → **hot reload** of certificates, CA bundle and peer allow-list without closing the listener or existing connections. Reload triggers: GUI save, `SIGHUP`, file mtime change (poll 30 s), secret-store version change. A failed reload (bad PEM, key mismatch, expired) **keeps the previous config** and raises an alert.
- Peer allow-list is enforced in `VerifyConnection` (after chain verification) for `request`/`require` modes; failures close the connection with alert `bad_certificate` and increment `tls_rejected_total{reason}`.
- Handshake runs with a deadline (`handshake_timeout`, default 10 s) so slow/stuck handshakes cannot hold a connection slot.
- Certificate expiry (leaf) is exported as a metric and triggers alerts at 30/14/7 days.
- Session tickets enabled with a per-process rotating key (Go default); session resumption allowed.
- SNI is not used for routing in v1 (one certificate per listener).

### 6.2 Client (sender) configuration

| Property | Default | Notes |
|---|---|---|
| `tls.enabled` | `true` (Designer default) | Go struct zero-value remains `false` for legacy flows without a `tls` block; new Designer connectors default to `true` via radio button and display a security warning when disabled |
| `tls.ca_ref` | system roots | PEM bundle; pins trust to a private CA when set (system roots are then **not** used) |
| `tls.server_name` | host | SNI and verification name |
| `tls.client_cert_ref` / `tls.client_key_ref` | — | optional, for mTLS (enabled via `tls.mtls_enabled`) |
| `tls.min_version`, `tls.cipher_suites` | as server | |
| `tls.pin_sha256` | empty | optional leaf or SPKI pin(s); mismatch → non-retryable-for-this-attempt connect failure + alert |
| `tls.insecure_skip_verify` | **false** | only settable with `tls.i_understand = true`; GUI shows a persistent warning; audited |

Verification uses Go's standard path building with `ServerName`; hostname verification is never disabled except via `insecure_skip_verify`. The negotiated version/cipher and peer certificate summary are recorded on the connection's health info and in the destination's `connectorMap`.

### 6.3 Testing certificates

Test helper `internal/testpki` (test-only package, stdlib `crypto/x509`) generates CA, server, client, expired, not-yet-valid, wrong-SAN, revoked-by-allowlist and weak-key certificates on the fly for the test matrix in §11.

---

## 7. Metrics (names for the in-repo Prometheus exposition)

Labels: `flow`, `connector`.

| Metric | Type | Notes |
|---|---|---|
| `joyconnect_mllp_connections_open` | gauge | listener |
| `joyconnect_mllp_connections_total{result="accepted|rejected_max|rejected_cidr|tls_failed"}` | counter | |
| `joyconnect_mllp_frames_received_total` / `_sent_total` | counter | |
| `joyconnect_mllp_frame_bytes` | histogram | |
| `joyconnect_mllp_frame_errors_total{kind}` | counter | `too_large`, `incomplete`, `protocol`, `garbage`, `resync` |
| `joyconnect_mllp_lenient_frames_total` | counter | |
| `joyconnect_mllp_ack_total{code}` | counter | sent (listener) / received (sender) |
| `joyconnect_mllp_ack_latency_seconds` | histogram | sender: write→ACK read |
| `joyconnect_mllp_tls_handshake_seconds` | histogram | |
| `joyconnect_mllp_tls_rejected_total{reason}` | counter | |
| `joyconnect_mllp_tls_cert_expiry_timestamp_seconds` | gauge | |
| `joyconnect_mllp_connect_failures_total` | counter | sender |

---

## 8. Logging and PHI

- Never log payloads at INFO or above. Frame events log sizes and counts only.
- Garbage bytes in the stream are logged as counts plus at most the first 16 bytes **hex-encoded**, at DEBUG only.
- NAK text returned to remote systems contains generic reasons unless `ack_error_detail` is enabled.

---

## 9. Configuration schema (JSON Schema source of truth: `mllp.schema.json`)

Listener properties: `listen_address`, `port`, `tls.*` (§6.1), `max_connections`, `max_conns_per_ip`, `idle_timeout`, `receive_timeout`, `write_timeout`, `max_message_size`, `framing.*`, `lenient_end`, `on_unexpected_start`, `charset`, `charset_from_msh18`, `ack_policy`, `ack_mode`, `nak_on_error`, `ack_error_detail`, `keepalive`, `allowed_cidrs`, `consecutive_errors`, `expect_ack`.

Sender properties: `host`, `port`, `tls.*` (§6.2), `connect_timeout`, `response_timeout`, `write_timeout`, `keep_connection`, `idle_close`, `max_connections`, `expect_ack`, `ack_correlation` (`strict|lenient`), `on_ae`, `on_ar`, `on_garbage_ack`, `charset`, `framing.*`, `max_message_size`, `template`, `keepalive`.

Defaults, ranges and `secret`/`file` formats are declared in the schema; the GUI renders forms from it (SPEC §6).

---

## 10. Concurrency model summary

```mermaid
flowchart LR
  subgraph Listener["Listener"]
    Accept["Accept goroutine"]
    Conns["N connection goroutines (<= max_connections): read frame -> Dispatch (blocks on backpressure) -> write ACK"]
    Accept --> Conns
  end

  subgraph Sender["Sender"]
    Workers["Queue worker goroutines (= max_connections): <= 1 conn each, strictly sequential"]
  end

  subgraph Shared["Shared state"]
    TLS["atomic *tls.Config snapshot"]
    Metrics["metrics (atomic counters)"]
    Health["health (mutex-protected struct)"]
  end

  Conns -.-> Shared
  Workers -.-> Shared
```

Context cancellation: `Stop(ctx)` cancels the accept loop and signals handlers; handlers observe `ctx.Done()` between frames (never mid-frame unless the grace period expires, then `conn.Close()`).

---

## 11. Test requirements

### 11.1 Framer vectors (byte-exact; hex)

| # | Input stream | Expected frames / events |
|---|---|---|
| F1 | `0B 41 42 43 1C 0D` | `["ABC"]` |
| F2 | `0B 41 1C 0D 0B 42 1C 0D` | `["A","B"]` |
| F3 | `0B 1C 0D` | `[""]` (empty payload) |
| F4 | `68 65 6C 6C 6F 0B 41 1C 0D` | `["A"]`, event `Garbage(5)` |
| F5 | `0D 0A 0B 41 1C 0D 0D 0A 0B 42 1C 0D` | `["A","B"]`, **no** garbage events |
| F6 | `0B 41 0B 42 1C 0D` (Resync) | `["B"]`, event `Resync` |
| F7 | same as F6 with `OnUnexpectedStart=Error` | `ErrProtocol` |
| F8 | `0B 41 1C 0B 42 1C 0D` (`LenientEnd`) | `["A","B"]`, event `LenientEnd` |
| F9 | `0B 41 1C 58` (not lenient) | `ErrProtocol` |
| F10 | `0B 41 42` then EOF | `ErrIncompleteFrame`, no frame delivered |
| F11 | `0B` + (`MaxFrameSize+1`) bytes | `ErrFrameTooLarge` (exactly when the limit is exceeded, memory ≤ limit + 1 buffer) |
| F12 | empty stream | `io.EOF` |
| F13 | `0B 41 1C 0D` then EOF | `["A"]` then `io.EOF` |
| F14 | payload containing bytes ≥ 0x80 (UTF-8 `C3 A9`) | delivered unchanged |

Writer vectors: `WriteFrame("ABC")` emits exactly `0B 41 42 43 1C 0D` in one `Write`; payload containing `0x0B` or `0x1C` → `ErrPayloadContainsFrameByte` and nothing written; custom framing (`Start=0x02, End1=0x03, End2=0x0A`) round-trips.

### 11.2 Framer properties

1. **Chunking independence:** for random frame sequences and random chunkings (including 1-byte reads, and reads that split exactly at `End1`/`End2`), output equals the reference output.
2. **Write/read inverse:** `Next` after `WriteFrame` returns the payload for any payload without frame bytes.
3. **Garbage tolerance:** random garbage inserted between frames never changes the frame sequence.
4. **Memory bound:** adversarial streams never exceed `MaxFrameSize + 64 KiB` retained.
5. Fuzz target `FuzzFrameReader` with the invariants above plus "never panics, always terminates".

### 11.3 Listener behaviour tests (loopback TCP, in-process)

- Single message → `AA` received, `MSA-2` equals sent `MSH-10`.
- 1,000 messages sequentially on one connection; 50 concurrent connections × 100 messages each; ordering per connection preserved.
- Client pipelines 10 frames in one write → 10 ACKs in order.
- Unparseable payload → fallback NAK `AR`; connection remains usable.
- `AFTER_SOURCE_PROCESSING` with a failing transformer → `AE`; with a succeeding one → `AA` only after the transformer ran (verified via test hook ordering).
- `max_connections` reached → surplus connection closed immediately; counters updated.
- `allowed_cidrs` rejects before TLS handshake.
- Idle timeout closes idle connections; receive timeout closes a half-sent frame (slow-loris test); `Dispatch` blocking under backpressure does **not** trip timeouts.
- Graceful stop: in-flight message completes and is ACKed; new connections refused.
- Frame split across TCP segments at every byte boundary (table-driven).
- Panic in a handler is contained and the listener keeps accepting.

### 11.4 Sender behaviour tests (against a scripted fake MLLP server)

- Happy path; `keep_connection` reuse across messages (single dial); `keep_connection=false` dials per message.
- ACK variants: `AA`, `AE`, `AR`, `CA/CE/CR`, garbage, no `MSA`, wrong `MSA-2` (strict vs lenient), ACK split in tiny chunks, ACK delayed past `response_timeout` → connection closed, attempt retryable, **next attempt uses a new connection** and a late ACK from the old one is never mistaken for a new response.
- Server closes after write but before ACK → retryable failure.
- Dial refused/unreachable → retryable, exponential backoff observed with injected clock.
- Payload with `0x0B` → non-retryable error, nothing sent.
- Large payload at and over `max_message_size`.
- `expect_ack=false` returns immediately after write.

### 11.5 TLS matrix (uses `internal/testpki`)

| Case | Expected |
|---|---|
| TLS 1.3 server + client, valid chain | success; `sourceMap.tls_version = TLS1.3` |
| Client offers only TLS 1.1 / server min 1.2 | handshake fails; `tls_rejected_total{reason="version"}` |
| `client_auth=require`, no client cert | rejected |
| `client_auth=require`, cert from wrong CA | rejected |
| `client_auth=require`, valid cert, not in `allow_peers` | rejected after handshake (`VerifyConnection`) |
| Valid cert matched by CN / SAN / SHA-256 allow-list | accepted; `tls_peer_*` populated |
| Server cert expired / not yet valid / wrong SAN (sender) | connect failure with specific reason; no data sent |
| Sender pinned to wrong SPKI | connect failure + alert |
| `insecure_skip_verify` without `i_understand` | rejected at config validation |
| Hot reload: replace server cert while connections are open | existing connections continue; new connections see the new cert; bad PEM keeps old config + alert |
| Slow/stuck handshake | closed at `handshake_timeout`; slot freed |
| Cipher policy | only configured/secure suites negotiated; CBC-SHA1 not selectable |

### 11.6 Interop checks (CI, containers; optional but required before GA)

- Round-trip against at least two independent MLLP implementations (e.g. a HAPI-based sender/receiver and a `netcat`/`openssl s_client` scripted exchange) in plain and TLS modes.
- `openssl s_client`/`s_server` handshake checks for TLS 1.2 and 1.3.

### 11.7 Benchmarks

`BenchmarkFrameReader` (1.5 KB frames; target ≥ 200 MB/s, 0 allocations per frame after warm-up apart from the payload copy), `BenchmarkListenerRoundTrip` (loopback, NOP sink; target ≥ 20,000 msg/s single core), `BenchmarkTLSRoundTrip`. CI fails on > 25 % regression.

---

## 12. Acceptance criteria

The package is done when:

1. All vectors (§11.1, §11.5) pass exactly as specified and all properties in §11.2 hold, including a 10-minute fuzz run per target.
2. Listener/sender behaviour suites (§11.3, §11.4) pass with `-race`.
3. The ACK correlation and desynchronization rules (§5.2, §5.3) are covered by tests that fail if the connection is reused after a timeout.
4. Coverage ≥ 90 % for `framer.go`, ≥ 85 % overall; `go vet` and `staticcheck` clean.
5. The package imports only the standard library plus `internal/*` packages.
6. Metrics in §7 are exposed and verified by a test scraping the in-repo exposition.
7. Interop checks (§11.6) pass before the milestone M2 exit (SPEC §16).
