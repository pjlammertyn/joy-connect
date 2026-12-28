# Package spec: `internal/vfs` and `internal/connector/file`

Parent: `SPEC.md` §7.3 (File connector, SMB, SFTP), §3.7 (delivery guarantees), §11.2 (secrets).
Depends on: `internal/secrets`, `internal/datatype/hl7v2` (`ParseBatch`), engine `Dispatcher` (see `engine.md` §5).
Third-party dependencies (SPEC §2.2): `github.com/hirochachacha/go-smb2`, `github.com/pkg/sftp`, `golang.org/x/crypto/ssh` (+ `ssh/knownhosts`). Everything else is stdlib.
Status: Draft v0.1. Behavioural contract; the conformance suite (§12.1) and the spike checklists (§13) are the acceptance criteria.

---

## 1. Scope

In scope: one `file` connector (source and destination) over three schemes — `local`, `sftp`, `smb` — via a small virtual filesystem (`vfs`) interface; polling, batching, idempotent ingest, post-processing, atomic writes, error classification, security of paths and credentials.

Out of scope: SMB server, FTP/FTPS, WebDAV, S3 (the `vfs.FS` interface allows them later), Kerberos for SMB, SFTP agent auth, DFS referrals, NetBIOS name resolution, SMB1.

Design principles:

1. **Never silently downgrade a security setting.** If a configured option (`require_signing`, `require_encryption`, host-key verification, TLS-like requirements) cannot be enforced by the library/server, the connector refuses to start with a precise error.
2. **Never expose partial files.** Destination writes are atomic by default; source reads ignore files that may still be written (§5.3).
3. **Exactly-once ingest, at-least-once delivery.** A file (or file part) becomes at most one message, even across crashes between "stored" and "moved/deleted" (§5.6).
4. **Confinement.** All paths stay inside the configured base directory (§3.2).
5. **One behaviour for three backends.** The same conformance suite runs against local, SFTP and SMB (§12.1); documented per-backend deviations are listed in §4.5, §6.6.

---

## 2. `vfs` interface

```go
package vfs

type FileInfo struct {
    Name    string      // base name
    Path    string      // full path as used by the FS (forward slashes, rooted at the FS root)
    Size    int64
    ModTime time.Time   // server time, UTC; resolution varies (§2.3)
    IsDir   bool
    Mode    fs.FileMode // best effort (SMB: synthetic)
    // Identity helps idempotency (§5.6): inode/fileid when available, 0 otherwise.
    FileID  uint64
}

type ListOptions struct {
    Recursive  bool
    MaxDepth   int  // default 8
    MaxEntries int  // default 100_000 per List call; exceeded -> ErrTooManyEntries
}

type FS interface {
    Scheme() string                                   // "local" | "sftp" | "smb"
    List(ctx context.Context, dir string, o ListOptions) ([]FileInfo, error) // files and dirs; no sorting guaranteed
    Stat(ctx context.Context, path string) (FileInfo, error)
    Open(ctx context.Context, path string) (io.ReadCloser, error)
    // Create opens for writing. flags: Excl (fail if exists), Trunc, Append (mutually constrained, §2.4).
    Create(ctx context.Context, path string, flags WriteFlags, perm fs.FileMode) (WriteCloser, error)
    // Rename moves within the same FS. mode: RenameNoReplace | RenameReplace.
    Rename(ctx context.Context, from, to string, mode RenameMode) error
    Remove(ctx context.Context, path string) error   // file only; ErrNotExist is not an error to callers that pass IgnoreMissing
    MkdirAll(ctx context.Context, dir string, perm fs.FileMode) error
    SetModTime(ctx context.Context, path string, t time.Time) error          // optional: ErrUnsupported
    Capabilities() Capabilities
    Close() error
}

type WriteCloser interface {
    io.Writer
    Sync() error     // flush to stable storage where supported; no-op otherwise
    Close() error    // must be called exactly once; error means the write must be considered failed
}

type Capabilities struct {
    AtomicRenameReplace bool // Rename(RenameReplace) is atomic
    NoReplaceRename     bool // Rename(RenameNoReplace) is atomic and race-free
    Append              bool
    SetModTime          bool
    CaseSensitive       bool
    ModTimeResolution   time.Duration
    FileID              bool
}
```

### 2.1 Errors (sentinel + wrapping with `errors.Is`)

`ErrNotExist`, `ErrExist`, `ErrPermission`, `ErrLocked` (sharing violation / busy), `ErrNotDir`, `ErrIsDir`, `ErrNoSpace`, `ErrTooLarge`, `ErrTooManyEntries`, `ErrUnsupported`, `ErrAuth` (credentials rejected), `ErrHostKey` (SFTP host key mismatch/unknown), `ErrProtocol`, `ErrTimeout`, `ErrConnection` (connection lost / refused / reset), `ErrInvalidPath`.

Classification used by the connector (§8):

| Class | Errors | Source behaviour | Destination `SendError.Retryable` |
|---|---|---|---|
| Transient | `ErrConnection`, `ErrTimeout`, `ErrLocked`, `ErrNoSpace` | skip file/poll, retry next poll | true |
| Auth/config | `ErrAuth`, `ErrHostKey`, `ErrPermission` | poll fails; backoff; alert after N; **no file is touched** | true (configurable `on_permission_error: retry|error`, default retry) with alert |
| Permanent | `ErrInvalidPath`, `ErrTooLarge`, `ErrExist` (in `create` mode), `ErrIsDir`, `ErrNotDir` | per-file error handling (§5.7) | false |
| Protocol | `ErrProtocol`, `ErrUnsupported` | flow start fails if detected at connect; else as transient | false for `ErrUnsupported`, true otherwise |

### 2.2 Context and timeouts

Every method honours `ctx` cancellation and deadlines. Backends that cannot interrupt a blocking call close the underlying connection on cancellation and mark the FS "needs reconnect". Default per-operation timeout `op_timeout` = 60 s; `List` = 120 s; transfers use a progress-based idle timeout `transfer_idle_timeout` = 60 s (no bytes moved) rather than a total-duration limit.

### 2.3 Time handling

`ModTime` is reported in UTC with the backend's resolution (local: ns; SFTP: 1 s; SMB: 100 ns FILETIME → ns). Comparisons across backends use `Capabilities.ModTimeResolution` truncation. **Server clock is never assumed to equal the engine clock**; age checks use local observation time (§5.3).

### 2.4 Write flags

`Excl` (create only), `Trunc` (create or truncate), `Append` (create or append; requires `Capabilities.Append`). `Excl|Append` is invalid. The connector never passes `Trunc` on a path that is visible to consumers when `atomic=true` (it writes a temp name).

### 2.5 Factory and connection ownership

```go
type Factory func(ctx context.Context, cfg Config, secrets SecretResolver) (FS, error)
func Register(scheme string, f Factory)
```

An `FS` instance owns **one** underlying connection/session (SMB session + share, SSH connection + SFTP client) and serializes the operations the library does not support concurrently. The connector holds one `FS` per source/destination thread (destination `threads` = number of `FS` instances). `FS` reconnects lazily after a connection-class error (§6.5, §7.5); callers see the error of the failed operation, and the next operation attempts to reconnect.

---

## 3. Paths

### 3.1 Normalization

All connector-level paths are **slash-separated, rooted at the configured base directory**. On input the connector converts `\` to `/` (so GUI users can paste Windows paths), collapses `//`, removes `.` segments and rejects empty names. Backend adapters translate to native form (SMB: backslashes, share-relative, no leading slash; SFTP: absolute POSIX path as given; local: `filepath.FromSlash`).

### 3.2 Confinement

- The configured `directory` is the **base**. Any path produced from templates, listings or batch names is resolved relative to the base and must satisfy `clean(path) == base || hasPrefix(clean(path), base + "/")`. A `..` segment anywhere in a template-derived component → `ErrInvalidPath` (not "cleaned away").
- Absolute paths in templates (`/etc/x`, `C:\x`) are rejected.
- **Symlinks (local, SFTP):** `follow_symlinks = false` (default): symlinks are skipped in listings (counted in a metric) and never opened. When `true`, the resolved real path (local: `filepath.EvalSymlinks`; SFTP: `RealPath`) must still be inside the base, otherwise skipped with a warning. SMB reparse points are skipped.
- Directory names created by `MkdirAll` follow the same rules.

### 3.3 Name sanitization for destination file names

Template results used as a **file name** (not a directory path) are sanitized, in this order:
1. Reject if empty after trimming whitespace.
2. Replace `/`, `\`, NUL and control characters (< 0x20, 0x7F) with `_`.
3. For `smb` (and optionally `local` on Windows): replace `< > : " | ? *` with `_`; strip trailing spaces and dots; if the stem (case-insensitive, before the first dot) is a reserved device name (`CON, PRN, AUX, NUL, COM1–9, LPT1–9`) prefix `_`.
4. Truncate to 255 bytes (UTF-8-aware) preserving the extension when possible.
5. Reject `.` and `..`.

Directory templates are split on `/`; each component is sanitized as above; empty components are dropped; `..` is rejected.

---

## 4. Local filesystem backend

- Uses `os`/`io/fs`. `Capabilities`: `AtomicRenameReplace=true` (POSIX `rename`; on Windows `MoveFileEx` with `MOVEFILE_REPLACE_EXISTING`), `NoReplaceRename` = true on Linux (`renameat2(RENAME_NOREPLACE)`) and Windows (`MoveFileEx` without replace); elsewhere emulated with `link`+`unlink` (documented as best effort), `Append=true`, `SetModTime=true`, `FileID` = inode (Unix) / file index (Windows).
- `Sync()` = `fsync`; after a rename the **parent directory is fsynced** (POSIX) when `durable=true` (default true for destinations).
- Temp files are created with `O_EXCL` in the target directory (same filesystem) with `0600` unless `file_mode` is set (default `0640`); final mode applied before rename.
- Windows: sharing violations map to `ErrLocked`; long paths use the `\\?\` prefix when > 240 chars.
- Case sensitivity probed at startup per base directory (create/lookup of a probe file) and exposed in `Capabilities`.

---

## 5. File source

### 5.1 Properties (schema source of truth: `file.schema.json`)

| Property | Default | Notes |
|---|---|---|
| `scheme` | `local` | `local | sftp | smb` |
| `directory` | — | base path on the FS |
| `file_pattern` | `*` | glob (`*`, `?`, `[a-z]`); matched against the **base name**; `pattern_mode: glob|regex` (RE2) |
| `exclude_pattern` | `*.tmp;*.part;*.lock;.*;~*` | `;`-separated globs, always applied |
| `recursive` / `max_depth` | false / 8 | patterns apply to base names, relative path available in `sourceMap` |
| `poll_interval` | `30s` | or `poll_cron` (5-field, engine timezone); mutually exclusive |
| `poll_on_start` | true | |
| `max_files_per_poll` | 1000 | remaining files are picked up by subsequent polls |
| `sort_by` | `name` | `name | modified | size`, with `sort_order: asc|desc` |
| `ready_check` | `stable` | `none | stable | age`; §5.3 |
| `stable_polls` | 2 | consecutive observations with identical size+mtime |
| `min_file_age` | `0s` | used by `age` and as an extra bound for `stable` (measured on local observation time) |
| `lock_check` | `open` | `none | open | companion`; §5.3 |
| `companion_suffix` | `.lock` | for `companion` |
| `after_processing` | `delete` | `none | delete | move`; §5.5 |
| `after_when` | `stored` | `stored | processed` — when the post-action runs (§5.5) |
| `move_to` | — | directory template (same FS); supports `${filename}`, `${date:...}`, `${timestamp}`, `${message.id}` |
| `on_error` | `none` | `none | move`; `error_dir` template |
| `collision` | `unique` | for `move`/`error_dir` targets that exist: `unique | overwrite | fail` |
| `batch` | `single` | `single | hl7_by_msh | lines | ndjson | json_array | xml(<path>)` |
| `max_file_size` | `64MiB` | larger files → permanent error (§5.7) |
| `charset` | `UTF-8` | decoding of content; bytes stored as read |
| `max_in_flight` | 100 | files/parts stored but not yet processed (backpressure) |
| `idempotency` | `auto` | `auto | always | off`; §5.6 |
| `follow_symlinks` | false | |
| `op_timeout`, `transfer_idle_timeout` | per §2.2 | |

SFTP/SMB connection properties: §6, §7.

> **Compatibility note:** `ParseSourceConfig` accepts both nested `vfs.*` fields (`vfs.scheme`, `vfs.host`, `vfs.port`, `vfs.username`, `vfs.password_ref`, `vfs.connect_timeout_ms`, `vfs.op_timeout_ms`, etc.) and legacy flat `scheme`, as well as integer millisecond aliases `poll_interval_ms` and `quiet_period_ms` emitted by the Designer schema form alongside Go `time.Duration` values.

### 5.2 Poll cycle

```
loop (interval | cron), no overlap (a poll runs to completion before the next is scheduled; a long poll skips ticks and logs once):
  1. ensure connected (reconnect with backoff, §8.2)
  2. entries := List(directory, {recursive, max_depth, max_entries})
  3. candidates := files (not dirs) matching file_pattern and not exclude_pattern; skip symlinks per §3.2
  4. sort per sort_by/sort_order ; take first max_files_per_poll
  5. for each candidate in order:
       a. ready check (§5.3)             -> not ready: remember observation, continue
       b. size check: size > max_file_size -> §5.7 (permanent)
       c. read whole file into memory (streamed with transfer_idle_timeout; abort if bytes read exceed size+1 MiB or max_file_size)
       d. re-Stat: if size or mtime differ from the pre-read values -> discard bytes, treat as "still changing", continue
       e. split into parts per `batch` (§5.4)
       f. for each part: Dispatch(InboundMessage{Raw: part, SourceMap, IdempotencyKey}) (blocks on backpressure / max_in_flight)
       g. register completion tracking for after_processing (§5.5)
  6. prune observation state for files no longer listed
```

Concurrency: one polling goroutine per source; files are processed sequentially in sort order (default). `max_concurrent_files` (default 1) may be raised to read several files in parallel (each with its own `FS` instance); ordering across files is then not guaranteed.

### 5.3 Readiness (is the file finished being written?)

The poller keeps an in-memory table `observed[path] = {size, mtime, firstSeen(local clock), stableCount}`, refreshed every poll (lost on restart; first poll after restart always re-observes).

- `ready_check = stable` (**default**): a file is ready when `size` and `mtime` are unchanged for `stable_polls` consecutive polls **and** at least `min_file_age` of *local* time elapsed since `firstSeen` of the current `(size, mtime)` pair. With `poll_interval = 30s` and defaults the minimum latency is therefore one extra poll. This does **not** depend on clock agreement between engine and server.
- `ready_check = age`: ready when `local_now - ModTime >= min_file_age`. Documented as clock-skew sensitive; the GUI warns when skew > 5 s is detected (via SFTP/SMB server time from a created temp file's mtime, measured once at start).
- `ready_check = none`: ready immediately (only for producers that write atomically via rename).
- `lock_check = open` (local, SMB): attempt to open the file for **exclusive read** (SMB: share mode none; local Windows: no sharing; POSIX: advisory `flock` try-lock, best effort); `ErrLocked` → not ready. SFTP cannot detect locks (`open` behaves like `none` there).
- `lock_check = companion`: a file `<name><companion_suffix>` existing in the same directory → not ready.
- **Final guard** (step 5d): re-`Stat` after reading; mismatch → not ready. This catches writers that append during the read.

Recommended producer pattern (shown in GUI help): write to a name matching `exclude_pattern` (`.tmp`) and rename when complete.

### 5.4 Batch splitting

The whole file (≤ `max_file_size`) is in memory; parts are slices. Each part becomes one message. `sourceMap.batch_index` (0-based) and `batch_size` (known) are set; for `single` both are 0/1.

| Mode | Rule |
|---|---|
| `single` | whole file = one message |
| `hl7_by_msh` | `hl7v2.ParseBatch` boundaries: a new part starts at each line beginning with `MSH` (followed by the field separator); `FHS/BHS/BTS/FTS` lines dropped; part bytes are the original bytes of its segments (lossless); content before the first `MSH` (other than batch headers and whitespace) → warning, discarded; zero parts → permanent error "no HL7 messages found" |
| `lines` | split on `\n` / `\r\n` / `\r`; empty and whitespace-only lines skipped; max line 4 MiB |
| `ndjson` | like `lines` and each part must be a complete JSON value (validated; invalid line → that part is rejected: counted, others continue; `batch_errors` recorded in `sourceMap` of the file's first part and logged) |
| `json_array` | top-level JSON array; each element re-serialized **from its original bytes** (token-offset slicing, number text preserved); a non-array top level → permanent error |
| `xml(<path>)` | path is `/a/b/c` or `//c` (child/descendant element names only, no predicates); each matching element's original bytes (including its subtree, with in-scope namespace declarations from ancestors added to the root of the part) form a part; XXE-safe tokenizer; no match → permanent error |

A batch file is "all or nothing" for **ingest**: if any `Dispatch` fails with a non-recoverable error before all parts were stored, none of the remaining parts are processed, the file is left in place, and the parts already stored are protected by their idempotency keys (§5.6) so the retry in the next poll stores only the missing ones.

### 5.5 Post-processing

Completion tracking: when all parts of a file have been dispatched, a `FileCompletion` record `{path, size, mtime, parts, outcomes}` is created. The engine reports per-part outcomes: `stored` (durably in live store) and later `processed` (message reached a final state, `engine.md` §12).

| `after_when` | Action runs when | Outcome mapping |
|---|---|---|
| `stored` (default) | all parts are `stored` | success → `after_processing` action |
| `processed` | all parts reached terminal state (SENT/FILTERED/ERROR) | all SENT/FILTERED → `after_processing`; any ERROR → `on_error` action |

Actions:

- `none`: nothing; the file is remembered in `file_seen` (§5.6) so it is not ingested again.
- `delete`: `Remove`; `ErrNotExist` ignored.
- `move`: target = `move_to` template (must resolve inside the same FS root; confined per §3.2); `MkdirAll` the directory; `Rename(RenameNoReplace)`; collision policy: `unique` appends `_1`, `_2`, … before the extension (≤ 1000 attempts), `overwrite` uses `RenameReplace`, `fail` leaves the file and logs an error. Cross-device/cross-share move is **not supported** (`ErrUnsupported`; use `delete` or `none`).
- `on_error = move` → same mechanics with `error_dir`.

If the action fails (transient), it is retried on each subsequent poll (the file is recognized via `file_seen` as "already ingested, post-action pending") with backoff; the pending state is kept in SQLite (`file_seen.post_state`) so it survives restarts.

### 5.6 Idempotent ingest (`file_seen`)

Identity of a file version: `key = sha256(scheme ‖ host ‖ share/base ‖ relative_path ‖ size ‖ mtime_ns_truncated_to_resolution ‖ file_id)`; for batch parts the key is `file_key ‖ part_index ‖ sha256(part_bytes)` (the content hash protects against a changed file with identical size/mtime on coarse-resolution servers).

- `Dispatch` carries `IdempotencyKey`. The engine inserts the key into `file_seen(flow_id, source_key, …)` **in the same SQLite transaction** that stores the message (`engine.md` §5.2). A duplicate key makes `Dispatch` return `ErrDuplicate` without creating a message.
- The poller treats `ErrDuplicate` as "already stored" (counts it, continues). Result: after a crash between "message stored" and "file deleted/moved", the file is **not** ingested twice.
- `idempotency = auto`: enabled when `after_processing = none` or `after_when = processed` or `max_in_flight`/crash windows exist (i.e., always for `delete/move` too — the cost is one indexed insert); `off` only for stress tests; `always` is the same as `auto` but also forbids `ready_check = none`.
- Retention: `file_seen` rows are deleted `file_seen_retention` (default 30 days) after their `seen_at` **only if** the file no longer exists in the listing (a file that remains with `after_processing = none` keeps its row so it is never re-ingested).
- A **modified file with the same name** (different size/mtime) is a new version and is ingested again (documented; this is the intended behaviour for producers that overwrite).

### 5.7 Per-file errors

| Condition | Action |
|---|---|
| larger than `max_file_size` | permanent: log + metric, `on_error` action (default `none`: file stays and is **not** retried while `(size,mtime)` is unchanged — remembered in memory and `file_seen` with `status=rejected`) |
| unreadable (`ErrPermission`) | transient/auth class: skip, retry next poll, alert after 5 consecutive polls |
| disappears between list and read (`ErrNotExist`) | ignore silently (producer consumed/moved it) |
| batch split error (no messages, invalid top-level) | permanent, same as oversize |
| `Dispatch` returns a flow-level error (e.g., engine stopping) | stop polling; file untouched |

---

## 6. SFTP backend

### 6.1 Properties

| Property | Default | Notes |
|---|---|---|
| `host`, `port` | —, `22` | |
| `username` | — | |
| `auth` | — | `password` \| `private_key` (PEM/OpenSSH format; `passphrase_ref` optional); both may be set (tried in order key → password); **no** keyboard-interactive, **no** agent in v1 |
| `host_key_verification` | `known_hosts` | `known_hosts` (inline text or secret ref, **required**) \| `pinned` (`sha256:<base64>` fingerprint(s)) \| `tofu` (trust on first use; the first seen key is stored and then pinned; requires an operator "accept key" action in the GUI — never auto-accepted unattended) \| `insecure` (needs `i_understand`, audited, warning) |
| `host_key_algorithms` | Go defaults | allow-list; `ssh-rsa` (SHA-1) excluded by default |
| `kex`, `ciphers`, `macs` | Go defaults | allow-list; legacy algorithms (CBC, SHA-1 MACs) only if listed explicitly |
| `connect_timeout` | `10s` | TCP + SSH handshake |
| `keepalive` | `30s` | SSH global request `keepalive@openssh.com` (want-reply); 3 missed → connection considered dead |
| `max_packet`, `concurrent_requests` | 32 KiB, 64 | `pkg/sftp` options (`MaxPacket`, `MaxConcurrentRequestsPerFile`) |
| `server_path_style` | `posix` | `windows` for OpenSSH-on-Windows (`/C:/dir`) |
| `preserve_mtime` | false | destination: `SetModTime` after write |

### 6.2 Connect sequence

1. Dial TCP with `connect_timeout` (honours `ctx`).
2. SSH handshake with `ssh.ClientConfig{User, Auth, HostKeyCallback, HostKeyAlgorithms, Config{KeyExchanges, Ciphers, MACs}, Timeout}`.
3. **Host key callback:** per policy; `knownhosts.New` for the inline/secret-ref known_hosts (supports hashed hosts, `[host]:port`, `@revoked`, `@cert-authority`). An unknown key under `known_hosts` → `ErrHostKey("unknown host key", fingerprint)`; a changed key → `ErrHostKey("HOST KEY CHANGED", old, new)` — never overridden automatically. Under `tofu`, the first key is **recorded as a pending key** and the connection **fails** until an operator accepts it (so a man-in-the-middle during unattended first start is not silently trusted).
4. Open SFTP subsystem (`sftp.NewClient`) with options; negotiate extensions; record `posix-rename@openssh.com` support (→ `Capabilities.AtomicRenameReplace`), `hardlink@openssh.com`, `statvfs@openssh.com`.
5. Resolve the base directory with `RealPath`; failure → `ErrNotExist` at connect (flow start error, not a retry loop).

### 6.3 Operations

- `List`: `ReadDir` (recursive implemented client-side with depth/entry limits); `Mode()` symlink bit honoured per §3.2; names containing `/` or NUL from a hostile server are dropped with a warning.
- `Open`: `sftp.File` with concurrent reads (`WriteTo` for large files); size cross-checked against `Stat`.
- `Create`: `OpenFile` with `O_WRONLY|O_CREATE|(O_EXCL|O_TRUNC|O_APPEND)`; uses `ReadFrom`/pipelined writes; `Sync()` = `fsync@openssh.com` if offered, else no-op.
- `Rename(NoReplace)`: standard SFTP v3 `SSH_FXP_RENAME` — **fails if the target exists** on conforming servers (OpenSSH does; some servers overwrite — detected by the §13 spike probe at connect and recorded in `Capabilities.NoReplaceRename`).
- `Rename(Replace)`: `PosixRename` when the extension is present (atomic); otherwise `Remove(target)` then `Rename` — **non-atomic** (window where the target is missing) and flagged in `Capabilities` and the GUI ("overwrite is not atomic on this server").
- Errors mapped from `*sftp.StatusError` codes: `FX_NO_SUCH_FILE → ErrNotExist`, `FX_PERMISSION_DENIED → ErrPermission`, `FX_FAILURE` with message heuristics (`exists`, `no space`) → `ErrExist`/`ErrNoSpace` else `ErrProtocol`, `FX_CONNECTION_LOST`/`io.EOF`/net errors → `ErrConnection`, `FX_OP_UNSUPPORTED → ErrUnsupported`.

### 6.4 Quirks handled

- Servers returning times with 1 s resolution: `ModTimeResolution = 1s`; idempotency keys truncate mtime accordingly.
- Servers that list `.`/`..`: filtered.
- Servers limiting read request size: `MaxPacket` auto-reduced on `FX_FAILURE` with a "packet too large" message (one retry).
- Windows OpenSSH paths (`/C:/Users/x`) via `server_path_style = windows`.

### 6.5 Reconnect

On `ErrConnection`/keepalive failure the SSH connection and SFTP client are closed; next operation reconnects with exponential backoff `1s → 60s` (+ jitter). In-flight writes are considered failed (temp file may remain on the server: orphan cleanup §9.6).

---

## 7. SMB backend

### 7.1 Properties

| Property | Default | Notes |
|---|---|---|
| `host`, `port` | —, `445` | direct TCP only |
| `share` | — | share name (no slashes) |
| `domain`, `username`, `password_ref` | — | NTLMv2; `password` is a secret; empty username → rejected (no guest/anonymous in v1 unless `allow_guest: true` with `i_understand`) |
| `min_dialect` | `2.1` | allowed `2.1`, `3.0`, `3.0.2`, `3.1.1`; SMB1 never |
| `require_signing` | `true` | enforced (§7.2) |
| `require_encryption` | `false` | when `true`, the session/share must use SMB3 encryption (§7.2) |
| `connect_timeout` | `10s` | |
| `keepalive` | `30s` | SMB2 ECHO |
| `tree_connect_timeout` | `10s` | |

### 7.2 Security enforcement (no silent downgrade)

After session setup the connector inspects the negotiated parameters exposed by the library (dialect, signing required/active, encryption active, cipher). Rules:

- `require_signing = true` and signing not active → close the session, `ErrProtocol("signing required but not negotiated")`.
- `require_encryption = true` and encryption not active (or dialect < 3.0) → close, `ErrProtocol("encryption required but not available")`.
- Negotiated dialect < `min_dialect` → close, error.
- If the library **cannot report** a property needed to verify a `require_*` option, the connector refuses to start with `ErrUnsupported("cannot verify <option> with this build")` (spike §13.2 decides which options are enforceable; unsupported ones are removed from the GUI instead of being ignored).
- The negotiated dialect/cipher/signing state is recorded in the connector `Health()` and shown in the GUI.

### 7.3 Operations

- Session: `smb2.Dialer{Initiator: &smb2.NTLMInitiator{User, Password, Domain}}` over a TCP conn with `connect_timeout`; `session.Mount(share)`; every call goes through `share.WithContext(ctx)` so cancellation aborts the operation (spike §13.2 verifies; otherwise the connection is closed on cancel).
- Paths are share-relative with backslashes (`dir\sub\file`); case-insensitive: `Capabilities.CaseSensitive=false` (patterns for `file_pattern` are matched case-insensitively **for smb**; collision checks for `unique` are case-insensitive).
- `List`: `ReadDir`; names `.`/`..` filtered; reparse points skipped (§3.2).
- `Open` for reading with share mode that permits other readers/writers is used for the normal read; the **lock probe** (§5.3) opens with exclusive share mode.
- `Create`: `OpenFile` with create/truncate/excl flags; `Append` uses write-at-EOF semantics if the library supports it (`Capabilities.Append` set from the spike; else `false` and `write_mode: append` is rejected for SMB).
- `Rename(NoReplace)`: SMB2 SET_INFO rename with `ReplaceIfExists=false` → `STATUS_OBJECT_NAME_COLLISION` → `ErrExist`. `Rename(Replace)`: `ReplaceIfExists=true` (atomic on the server for most implementations; recorded in `Capabilities.AtomicRenameReplace` from the spike; if the library lacks the flag, emulated by remove+rename and flagged non-atomic).
- A file open elsewhere cannot be renamed/deleted: `STATUS_SHARING_VIOLATION` (0xC0000043) → `ErrLocked`; `STATUS_ACCESS_DENIED` → `ErrPermission` (**except** on delete-pending files: `STATUS_DELETE_PENDING` → `ErrLocked`); `STATUS_OBJECT_NAME_NOT_FOUND`/`PATH_NOT_FOUND` → `ErrNotExist`; `STATUS_DISK_FULL`/`STATUS_QUOTA_EXCEEDED` → `ErrNoSpace`; `STATUS_LOGON_FAILURE`/`ACCOUNT_*` → `ErrAuth`; `STATUS_NETWORK_NAME_DELETED`/`CONNECTION_*`/`io.EOF` → `ErrConnection`; `STATUS_BAD_NETWORK_NAME` → `ErrNotExist` at mount (config error).
- `SetModTime`: SET_INFO basic information when supported.
- `Sync()`: SMB2 FLUSH if available (write-through is requested on create when `durable=true`).

### 7.4 Locked files in the source

`ErrLocked` while opening a candidate is **not an error**: the file is skipped for this poll (`ready_check` outcome "locked"), counted in `joyconnect_file_locked_skips_total`, and retried next poll. If a file stays locked longer than `locked_warn_after` (default 1 h), a warning alert is raised once.

### 7.5 Reconnect

On `ErrConnection` (including `STATUS_NETWORK_NAME_DELETED`, reset, ECHO timeout) the session and tree connection are torn down and re-established with backoff `1s → 60s`.

### 7.6 Limitations (documented)

NTLMv2 only; no Kerberos, no DFS, no SMB1, no NetBIOS (port 139), no share enumeration. Server-side restrictions such as "Digitally sign communications (always)" are satisfied via `require_signing`; servers that *require* encryption work only if the library negotiates it (spike §13.2).

---

## 8. Common connection management

### 8.1 Health

`Health()` reports: `connected`, `scheme/host`, `last_poll_at`, `last_success_at`, `last_error` (class + message, secrets redacted), `consecutive_failures`, `files_pending`, and for SFTP/SMB the negotiated security parameters.

### 8.2 Backoff

Connection establishment failures use exponential backoff `1s → 60s` (+ ±20 % jitter) *within* a poll cycle's attempt; the poll interval still applies between attempts (whichever is longer). After 5 consecutive failed polls an alert `file_source_unreachable` is raised; recovery clears it.

### 8.3 Credentials and logging

Secrets are resolved just-in-time from `internal/secrets`, kept only in the connection object, zeroed on close where Go allows. Never logged: passwords, key material, passphrases. Logs contain host, share/directory, **file names** only at DEBUG (file names may be PHI-adjacent), counts and error classes at INFO. Remote error strings are logged with paths redacted at INFO.

---

## 9. File destination

### 9.1 Properties

| Property | Default | Notes |
|---|---|---|
| `scheme`, connection props | | as §5.1/§6/§7 |
| `directory` | — | template; confined (§3.2) |
| `file_name` | `${message.id}_${date:yyyyMMddHHmmss}.dat` | template, sanitized (§3.3) |
| `write_mode` | `create` | `create` (fail if exists) \| `overwrite` \| `append` \| `unique` |
| `atomic` | `true` | temp + rename (not for `append`) |
| `temp_suffix` | `.tmp` | temp name = `<final>.<ulid><suffix>`; matches the default source `exclude_pattern` |
| `create_dirs` | `true` | |
| `durable` | `true` | fsync/flush before rename (local/SFTP/SMB where supported) |
| `charset` | `UTF-8` | transcode ENCODED content |
| `line_ending` | `keep` | `keep | lf | crlf | cr`; for HL7 `\r` segment terminators `keep` leaves them untouched |
| `append_newline` | `false` | add `line_ending` after content (append mode default true) |
| `file_mode` | `0640` | local/SFTP |
| `preserve_mtime` | `false` | |
| `write_marker` | none | `<suffix>` e.g. `.done`: after the final rename create an empty `<final><suffix>` file |
| `template` | `${message.toString()}` | content template |
| `max_file_size` | `256MiB` | |
| `threads` | 1 | = number of `FS` instances (SPEC §8.11) |
| `orphan_cleanup` | `1h` | §9.6 |

> **Compatibility note:** `ParseDestConfig` accepts both nested `vfs.*` fields (`vfs.scheme`, `vfs.connect_timeout_ms`, `vfs.op_timeout_ms`, etc.) and legacy flat `scheme`.

### 9.2 Send algorithm

```
Send(ctx, out):
  dir  := resolveDir(template)           // §3.3, confined
  name := sanitize(resolveName(template))
  data := render(template) -> transcode(charset) -> apply line_ending / append_newline ; len <= max_file_size else ErrTooLarge
  fs.MkdirAll(dir) if create_dirs
  switch write_mode:
    create:
      atomic:  tmp := dir/name.<ulid>.tmp ; write ; Sync ; Rename(tmp, final, NoReplace) -> ErrExist => permanent error (cleanup tmp)
      !atomic: Create(final, Excl) ; write ; Sync ; Close
    overwrite:
      atomic:  tmp ; write ; Sync ; Rename(tmp, final, Replace)
      !atomic: Create(final, Trunc) ; write ; Sync ; Close
    unique:
      for n in 0..99: candidate := name | name_n ; (create semantics as above) ; ErrExist -> next n ; after 100: ErrExist (permanent)
    append:
      Create(final, Append) ; write ; Sync ; Close           // atomic not applicable; requires Capabilities.Append
  if write_marker: Create(marker) ; Close
  if preserve_mtime: SetModTime(final, received time)
  return Response{ connectorMap: file_path, file_size, final_name }
```

Rules:

- Any error before the final rename → remove the temp file (best effort, error ignored but counted) and return the classified error. A connection error mid-write leaves a temp file on the server; it is cleaned by §9.6.
- `create` + `atomic` relies on `RenameNoReplace`. If the backend lacks atomic no-replace (`Capabilities.NoReplaceRename=false`), the connector falls back to `Stat` + `Rename` with a documented race window and sets a one-time warning event.
- Success is reported **only after** the final rename (and marker, if configured) completed without error. If the rename succeeded on the server but the response was lost (connection error), the retry will hit `ErrExist` in `create` mode: configurable `on_exists_after_retry: success_if_identical | error` (default `success_if_identical`: size and SHA-256 of the existing file are compared with the data to send; identical → treated as success). This makes retries idempotent without `overwrite`.

### 9.3 Response and maps

`Response.Status = SENT`; `connectorMap`: `file_path` (relative to base), `file_name`, `file_size`, `attempt_temp` (temp name used). No `RESPONSE` content stage.

### 9.4 Content rendering

Template variables per SPEC §7.3.2. `${date:<layout>}` accepts Java-style (`yyyyMMdd`) and Go layouts; evaluated in the engine timezone; `${message.id}` is the numeric ID; `${uuid}` v4; `${sourceMap.k}`, `${flowMap.k}`, `${metadata.col}`: values are sanitized as file-name components when used in `file_name` (e.g., a patient ID with `/`). Unknown variable → empty string and a warning (never an error, to avoid blocking deliveries).

### 9.5 Ordering and concurrency

With `threads = 1`, files are written in queue order. With `threads > 1`, concurrent writes to different names are safe; `append` mode to the **same** file from multiple threads is serialized by an in-process per-path mutex (cross-process appends are not coordinated).

### 9.6 Orphan temp cleanup

Every `orphan_cleanup` interval (and at start), the destination lists its target directory (non-recursive; or the set of directories it has written to since start, capped at 100) and removes files matching `*.<26-char ulid><temp_suffix>` older than `2 × orphan_cleanup` (age by local observation as in §5.3, never by server clock alone). Never removes files not matching the exact temp pattern.

---

## 10. Configuration defaults and validation

- Validation on save (`Validate(props)`): scheme-specific required fields; mutually exclusive options; `move_to` / `error_dir` must be inside the base after template resolution with sample values; `poll_interval ≥ 1s`; `max_file_size ≤ 1 GiB`; `batch=xml(...)` path syntax; regex compile; template syntax; `host_key_verification=insecure` requires `i_understand`; `write_mode=append` rejected when the backend lacks append; `require_*` options flagged unsupported when the build cannot enforce them.
- **Test connection** (GUI action): connect, resolve base directory, list (≤ 10 entries), for destinations create+rename+delete a probe temp file; for SFTP report host-key fingerprint and extension support; for SMB report dialect/signing/encryption; never reads file contents.

---

## 11. Metrics (in-repo exposition; labels `flow`, `connector`, `scheme`)

`joyconnect_file_polls_total{result="ok|error"}`, `_poll_seconds`, `_files_listed_total`, `_files_ingested_total`, `_parts_ingested_total`, `_files_skipped_total{reason="not_ready|locked|pattern|symlink|too_large|duplicate"}`, `_bytes_read_total`, `_post_actions_total{action,result}`, `_files_written_total`, `_bytes_written_total`, `_write_seconds`, `_temp_orphans_removed_total`, `_connect_failures_total{class}`, `_reconnects_total`, `_pending_post_actions`, `_locked_skips_total`, `_rejected_files_total`.

---

## 12. Tests

### 12.1 `vfs` conformance suite (one suite, run against local, in-memory fake, SFTP container, SMB container)

Each case asserts identical behaviour except where `Capabilities` declares otherwise:

| Group | Cases |
|---|---|
| Basic | create/read/stat/list/remove/mkdirall; empty file; 0-byte list; 100k-entry directory (`ErrTooManyEntries` at limit); unicode names (NFC, emoji, spaces); long names (255 B) |
| Rename | NoReplace on missing target succeeds; on existing target → `ErrExist` (where `NoReplaceRename`); Replace overwrites; rename of open-for-write file → `ErrLocked` (local Windows/SMB); rename across directories; rename non-existent → `ErrNotExist` |
| Write | `Excl`; `Trunc`; `Append` (where supported); large file (1 GiB streamed, constant memory); write error mid-stream (disk quota/cancel) → no final name visible when atomic |
| Errors | permission denied, not found, not a directory, is a directory, no space (tmpfs/quota), auth failure, wrong share/base, connection reset mid-transfer → correct sentinel; error text free of secrets |
| Context | cancel during List/Open/Read/Create/Rename aborts within 1 s; deadline exceeded → `ErrTimeout`; connection reusable (or reconnects) afterwards |
| Paths | traversal vectors (`..`, `../x`, `a/../../b`, absolute, backslash variants, trailing dots/spaces on SMB, reserved Windows names) all rejected/sanitized as §3 |
| Symlinks (local, SFTP) | link inside base skipped/followed per option; link escaping base never followed |
| Time | mtime resolution matches `Capabilities`; `SetModTime` round trip where supported |
| Reconnect | server restart between operations → one failed op then recovery; keepalive detects dead peer within `3 × keepalive` |

### 12.2 Source behaviour (in-memory FS with fake clock and scripted producers; plus container integration)

- Ready check: file growing across polls not ingested until stable; producer using tmp+rename ingested at once with `ready_check=none`; file modified between read and re-stat discarded; clock skew of ±1 h between server and engine does not affect `stable` mode and is flagged for `age`.
- Locked file skipped then ingested after release (local Windows runner, SMB container).
- Sorting (name/modified/size, asc/desc), `max_files_per_poll` fairness over multiple polls, `max_in_flight` backpressure (poller blocks, memory flat).
- Batch vectors (golden files in `testdata/file/`): HL7 file with `FHS/BHS` + 3 messages (3 parts, bytes identical to input slices); HL7 with leading junk; CRLF/CR line files; NDJSON with one bad line; JSON array of 3 objects incl. big numbers and unicode; XML with namespaces and `//item` and `/root/list/item`; empty file; file of only whitespace.
- Post-processing: delete/move/none × stored/processed; collision `unique` naming; move failure retried after restart (pending state persisted); `on_error` move.
- **Idempotency:** crash injection after `Dispatch` stored all parts and before post-action → restart → no duplicate messages, post-action completes; crash mid-batch (2 of 3 parts stored) → restart stores only the missing part; modified file (new size/mtime) ingested as new; identical re-upload with identical size+mtime but different content (coarse mtime) → detected via part content hash.
- Poll lifecycle: no overlapping polls; cron schedule; stop during a poll drains the current file then stops; backpressure released on stop.

### 12.3 Destination behaviour

- Atomic write: kill the process at every step (after temp create, mid-write, after Sync, before rename, after rename) → consumers never observe a partial final file; orphan temp removed by §9.6; message is retried and succeeds.
- Mode matrix: `create/overwrite/unique/append` × `atomic on/off` × backends (declared unsupported combinations rejected at validation).
- Retry idempotence: simulated lost rename response → retry sees `ErrExist` → `success_if_identical` marks SENT; non-identical content → permanent error.
- Name templates: sanitization vectors (`${metadata.mrn}` = `a/b`, `..\x`, `CON`, `name.`, 300-char values, unicode); traversal attempts impossible.
- Content: charset transcoding (UTF-8 → ISO-8859-1 with unmappable char → `ErrInvalidValue`, non-retryable), line-ending conversions, `append_newline`.
- Marker file written after final rename only; failure to write marker → retry (final file exists → identical → marker created on retry).
- Orphan cleanup only touches exact temp patterns older than threshold.

### 12.4 Container integration (CI)

- **OpenSSH** (`linuxserver/openssh-server` or equivalent): password + key auth, wrong password, wrong key, host key unknown/changed/pinned/tofu flow, forced SFTP-only chroot, read-only directory, quota-full filesystem, server restart during transfer, `ssh-rsa`-only server (refused by default), algorithm allow-list mismatch.
- **Samba** (`dperson/samba` or equivalent): NTLMv2 auth, wrong password, wrong share, `server signing = mandatory`, `smb encrypt = required` (expected outcome decided by the spike), file locking via a second client holding an open handle, case-insensitive collisions, `map archive`, ACL-denied directory, share restart.
- Windows Server SMB share (manual/nightly self-hosted runner): sharing violation codes, reparse points, long paths.

### 12.5 Fuzz and property tests

`FuzzBatchSplit` (all modes: never panics; parts concatenated/ordered consistent with input for lossless modes), `FuzzSanitizeName` (output always a single safe component), `FuzzConfine` (no resolved path escapes base), `FuzzGlob`, idempotency-key stability (same inputs → same key; any component change → different key), property: for random file/poll/crash sequences the number of stored messages per file version ≤ 1 and ≥ 1 once a poll completed successfully.

### 12.6 Benchmarks

Local source: ingest 10,000 × 2 KB files ≤ 15 s on the reference machine with `max_concurrent_files=4`; batch split of a 64 MiB HL7 file into ~40k messages ≤ 1 s; SFTP read 1 GiB ≥ 150 MB/s on loopback; sanitizer/confine ≤ 1 µs per call.

---

## 13. Spike checklists (M0/M4; record results in `docs/dependencies.md`, amend this file if reality differs)

### 13.1 `pkg/sftp` + `x/crypto/ssh`

| # | Check | If not as assumed |
|---|---|---|
| 1 | `posix-rename@openssh.com` detectable via `Client.HasExtension`; `PosixRename` atomic overwrite | Mark `AtomicRenameReplace=false`, use remove+rename |
| 2 | Standard `Rename` on existing target fails on OpenSSH/ProFTPD/Windows OpenSSH; probe procedure at connect (create two temp files, rename one over the other, delete both) determines `NoReplaceRename` | Treat as unsupported → stat+rename fallback |
| 3 | Keepalive via `SendRequest("keepalive@openssh.com", true, nil)` works on common servers | Fall back to periodic `Stat(".")` |
| 4 | `HostKeyCallback` + `knownhosts` handle hashed entries, non-default ports, `@revoked` | Own parser (small) |
| 5 | Concurrent reads/writes tuning gives ≥ 150 MB/s loopback | Tune packet size/concurrency |
| 6 | Algorithm allow-lists (`Config.KeyExchanges/Ciphers/MACs`, `HostKeyAlgorithms`) enforceable and legacy ones excluded by default | Document available subset |
| 7 | `fsync@openssh.com` extension available through `sftp.File.Sync` (check version) | `Sync()` no-op; document |
| 8 | Context cancellation: closing the connection unblocks all pending operations within 1 s | Wrap operations in goroutines with abandon-on-cancel |

### 13.2 `go-smb2`

| # | Check | If not as assumed |
|---|---|---|
| 1 | Negotiated dialect, signing state, encryption state/cipher are queryable after session setup | Remove `require_signing`/`require_encryption` from the GUI, or contribute/patch; never accept the option without verification |
| 2 | SMB 3.x encryption actually used when the server requires it (`smb encrypt = required`) | Document as unsupported; `require_encryption` unavailable |
| 3 | `WithContext` cancels in-flight operations promptly | Close session on cancel |
| 4 | Rename with `ReplaceIfExists` true/false available (or emulate) | Emulate; mark non-atomic |
| 5 | Append / write-at-end semantics | `Capabilities.Append=false` |
| 6 | Status → error mapping preserves NT status (to distinguish sharing violation, delete pending, disk full, logon failure) | Map by string match; add tests |
| 7 | Exclusive-open (share mode none) available for the lock probe | Use plain open and rely on `stable` readiness |
| 8 | List performance for 100k entries; handle leaks under 10⁶ operations | Paginate; recycle session after N ops |
| 9 | Reconnect after `STATUS_NETWORK_NAME_DELETED` and after server restart without goroutine leaks (`goleak`) | Tear down and rebuild the whole session |
| 10 | Transitive module count and licences within SPEC §2.2 | Re-evaluate or vendor a minimal client |

---

## 14. Acceptance criteria

The packages are done when:

1. The conformance suite (§12.1) passes against local, the in-memory fake, an OpenSSH container and a Samba container, with documented, tested deviations only where `Capabilities` say so.
2. Source and destination behaviour suites (§12.2, §12.3) pass, including all crash/idempotency injections, under `-race`.
3. Both spike checklists (§13) are complete; any security option not enforceable by the pinned libraries is **absent from the GUI/schema** rather than ignored.
4. Fuzz targets run 10 minutes each in CI without findings; `go vet`/`staticcheck` clean; coverage ≥ 85 %.
5. No secret ever appears in logs, error strings, metrics or stored `error_trace` (tested with canary secrets).
6. Benchmarks (§12.6) meet targets; the dependency budget (SPEC §2.2) holds with the three libraries recorded.
