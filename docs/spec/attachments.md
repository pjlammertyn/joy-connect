# Package spec: `internal/blob` (attachments / large content)

Parent: `SPEC.md` §8 (storage), `engine.md` §5 (ingest), `msglog.md` §9 (retention).
First consumers: `connector-dicom.md` (pixel data), `connector-fhir.md` (large `Binary`/`Attachment.data`), `connector-webservice.md` (large bodies, later MTOM).
Status: Draft v0.1. Behavioural contract; the tests in §9 are the acceptance criteria.

---

## 1. Why

Messages are held in SQLite (live store) and Parquet (message log). Both are the wrong place for objects of hundreds of megabytes (DICOM series, scanned documents): memory pressure, SQLite WAL growth, Parquet row groups of one row. A **content-addressed blob store** keeps large content on disk; messages carry small **references**.

Principles:

1. **Streaming, never buffering:** blobs are written and read as streams; peak memory per blob is O(buffer).
2. **Content-addressed and immutable:** `sha256` is the identity; a blob never changes; identical content is stored once.
3. **Reference counting by message link**, tied to message lifetime (live + archived), not to scripts.
4. **Opt-in per connector:** connectors decide what is offloaded (`inline_limit`); everything else stays inline.
5. **PHI-aware:** optional encryption at rest with the same key hierarchy as `msglog.md` §3.5; never logged.

---

## 2. Reference format

A reference is a URI string: `joy-connect-blob:sha256/<64 hex>` (optionally `?size=<bytes>&type=<media-type>` — informational; the hash identifies the content). References appear **inside message content** wherever the data type has a natural slot:

| Data type | Where |
|---|---|
| `dicom` (DICOM JSON, PS3.18) | `BulkDataURI` of bulk elements (e.g., PixelData) |
| `fhir` (JSON) | `Attachment.url` / `Binary.data` replaced by an extension `https://joy-connect.invalid/StructureDefinition/blob-ref` holding the URI (original `data` removed) |
| `json` / `xml` / `raw` | by convention a string value/attribute/line containing the URI; scripts create it via `blob.put` (below) |

Resolution happens at the **edges**: connectors that must send the real bytes (DICOM C-STORE, STOW-RS, HTTP body templates `${blob:<ref>}`, file destinations `${blob}`) call `blob.Open(ref)`; connectors that receive large content call `blob.Put`.

---

## 3. Go API

```go
package blob

type Ref struct { SHA256 [32]byte; Size int64; Type string }
func (r Ref) String() string                       // joy-connect-blob:sha256/<hex>?size=..&type=..
func ParseRef(s string) (Ref, error)

type Store interface {
    // Put streams r into a temp file, hashing as it goes. Aborts with ErrTooLarge past max.
    // Returns the Ref; the blob is "pending" (owned by the Lease) until Link or lease expiry.
    Put(ctx context.Context, r io.Reader, o PutOptions) (Ref, *Lease, error)
    Open(ctx context.Context, ref Ref) (io.ReadSeekCloser, error)      // ErrNotFound; decrypts transparently
    Stat(ctx context.Context, ref Ref) (Info, error)
    // Link ties blobs to a message connector row inside the engine's writer unit (same SQLite tx).
    Link(tx *sql.Tx, flowID string, messageID int64, connectorID int32, refs []Ref) error
    // Unlink is called by retention/tombstone paths (see §5).
    Unlink(tx *sql.Tx, flowID string, messageIDs []int64) error
}
type PutOptions struct { MaxSize int64; Type string; TTL time.Duration /* lease length, default 1h */ }
type Lease struct{ /* Release() frees a pending blob early; expiry GC deletes unlinked blobs */ }
```

---

## 4. Layout and durability

- Path: `<data_dir>/blobs/sha256/<hh>/<hh>/<64hex>` (`hh` = first two byte pairs), files `0600`, directories `0700`; temp files in `<data_dir>/blobs/tmp/<ulid>.part`.
- `Put`: write to temp, `fsync`, hash while writing; if the final path exists (dedupe) the temp is deleted; otherwise `rename` (atomic) + directory fsync. Pending blobs are tracked in SQLite `blob_pending(sha256, lease_until)`.
- Encryption (flow option `encrypt_content`): file content = chunked AES-256-GCM (64 KiB chunks, per-chunk nonce derived from file nonce + counter, AAD = chunk index ‖ sha256 of **plaintext** ‖ key id); the **name** remains the plaintext hash (dedupe within a key; documented side flow: existence of a known plaintext can be confirmed by someone with filesystem access — use `encrypt_content` together with disk encryption, or `blob.hash_secret` to salt names with an HMAC key, `name = HMAC(secret, sha256)`, which disables cross-instance dedupe).
- Max blob size: `blob.max_size` (default 4 GiB; per-connector override); disk space check before `Put` (`blob.min_free` default 5 GiB or 5 %).

---

## 5. Tables and lifecycle

```sql
CREATE TABLE blobs (
    sha256 BLOB PRIMARY KEY, size INTEGER NOT NULL, type TEXT, created_at INTEGER NOT NULL,
    encrypted INTEGER NOT NULL DEFAULT 0, key_id INTEGER, last_linked_at INTEGER
) WITHOUT ROWID;

CREATE TABLE blob_links (
    flow_id TEXT NOT NULL, message_id INTEGER NOT NULL, connector_id INTEGER NOT NULL,
    sha256 BLOB NOT NULL, PRIMARY KEY (flow_id, message_id, connector_id, sha256)
) WITHOUT ROWID;
CREATE INDEX idx_blob_links_sha ON blob_links(sha256);

CREATE TABLE blob_pending (sha256 BLOB NOT NULL, lease_until INTEGER NOT NULL, owner TEXT, PRIMARY KEY (sha256, owner));
```

Lifecycle:

1. A connector calls `Put` before `Dispatch`; the returned `Ref` goes into the message content; the **`Dispatch` T1 unit calls `Link`** for every ref found in `InboundMessage.Blobs` (declared explicitly by the connector — the engine does not scan content). Links are written for connector 0; **destination rows inherit** links at T2 (their ENCODED content may reference the same blobs).
2. Scripts that create blobs (`blob.put(data)`) attach them to the current message via the same declaration (`ctx.attach(ref)`), linked in T2.
3. Pending blobs without a link after `lease_until` (+ 10 min grace) are deleted by the GC.
4. **Retention and erasure:** when `msglog` removes a Parquet file (retention/purge/compaction drop), it first reads that file's `(message_id)` column and calls `Unlink(flow, ids)` **inside the same transaction that marks the file obsolete**. Tombstoning a message unlinks its rows. Live-store deletions (flush) do **not** unlink: archived rows keep the links (the flush transaction re-keys nothing; links are by `(flow, message, connector)`).
5. **GC** (every 10 min, rate-limited): delete blobs with no `blob_links` and no `blob_pending`, older than `gc_grace` (default 1 h); verify by `SELECT 1 FROM blob_links WHERE sha256=?` immediately before unlinking the file, inside a transaction that also deletes the `blobs` row (no TOCTOU: a concurrent `Link` inserts first or the GC aborts).
6. Missing blob at send time → `ErrNotFound` → destination `ERROR` (non-retryable; "attachment missing").

---

## 6. Interaction with other components

- **Message size limits:** `max_message_size` applies to the inline content only; blob size to `blob.max_size`.
- **msglog:** content stages store the reference strings; search treats them as ordinary text; `joy-connect storage verify` additionally checks that every link has a blob file (`--blobs`).
- **Backup/restore:** blobs are immutable files (copyable while running); `joy-connect backup` includes `blob_links`/`blobs` tables consistently with the SQLite snapshot; restore verifies hashes lazily (`joy-connect blob verify`).
- **GUI:** message viewer shows attachments (name/type/size/hash) with download (requires PHI permission, audited) and preview for images/PDF where the browser can render safely (`Content-Disposition: attachment` for unknown types; sandboxed `<img>` only for image/png|jpeg|gif|webp; DICOM pixel data **not** rendered in v1).
- **API:** `GET /api/v1/blobs/{sha256}` (authenticated, PHI-permission, audited, range requests supported); no listing endpoint.

---

## 7. Metrics

`joyconnect_blob_put_bytes_total`, `_put_seconds`, `_dedupe_hits_total`, `_open_total`, `_store_bytes`, `_store_files`, `_pending`, `_gc_deleted_total`, `_gc_seconds`, `_missing_total`, `_free_bytes`.

---

## 8. Configuration

```yaml
storage:
  blobs:
    dir: /var/lib/joy-connect/blobs      # default <data_dir>/blobs
    max_size: 4GiB
    min_free: 5GiB
    gc_interval: 10m
    gc_grace: 1h
    hash_secret_ref: null          # optional HMAC naming secret
```

---

## 9. Tests and acceptance

- Put/Open round trip for sizes 0 B, 1 B, 64 KiB ± 1, 1 GiB (constant memory ≤ 8 MiB RSS growth); hash equals independent `sha256sum`.
- Dedupe: same content from two flows → one file, two link sets; unlink one → blob stays; unlink both → GC deletes after grace.
- Crash matrix: kill after temp write / after fsync / after rename / before `Link` commit / after commit → no dangling links to missing blobs, no leaked blobs beyond `gc_grace + interval`.
- Concurrency: parallel `Put` of identical content; GC racing with `Link` (property test: a linked blob is never deleted).
- Encryption: plaintext absent from files (grep), tamper detection (flip a bit → read error), key rotation (old key id readable).
- Retention integration: file removal unlinks exactly the message set of that file; erasure of a tombstoned message removes its blobs after GC.
- Range reads (`Seek`) over encrypted and plain blobs.
- Fuzz `ParseRef`; benchmarks: Put ≥ 400 MB/s (NVMe, no encryption), Open+Read ≥ 1 GB/s cached.
- Acceptance: all tests green under `-race`; no blob content in logs/metrics/errors (canary test); `go vet`/`staticcheck` clean; stdlib-only imports (+ `internal/*`).

### Amendments to apply elsewhere

1. `engine.md` §5.1/§5.2: `InboundMessage.Blobs []blob.Ref` and a T1 `Link` call; `DispatchBatch` (see `connector-script.md` §3.3).
2. `msglog.md` §9.4/§9.5: retention/purge/compaction call `Unlink` in the transaction that obsoletes files.
3. `SPEC.md` §12.3 (backup/packaging) lists `blobs/` (applied).
