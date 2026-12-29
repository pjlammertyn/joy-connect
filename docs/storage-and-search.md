<!-- SPDX-License-Identifier: MPL-2.0 -->

# Storage, Parquet Archives, Search & Blobs

This guide covers Joy Connect's three-tier storage architecture, dynamic Parquet message-log schema, Bloom filters and trigram indexes, fast pruned search execution, content-addressed encrypted blob storage, retention/erasure, and crash-recovery invariants.

For backup/restore and CLI maintenance commands, see [operations.md](operations.md). For configuration parameters, see [configuration.md](configuration.md).

---

## 1. Three-Tier Storage Architecture

1. **Live Store (`SQLite WAL` default or `PostgreSQL`):**
   - Stores active/in-flight messages, destination queues, leases, flow deployments (`flow_deployments`), runtime pause flags (`flow_runtime_state`), file-ingest idempotency (`file_seen`), message-ID counters (`flow_counters`), and persisted `flow_stats`.
   - `message_id` is a monotonically increasing per-flow `INT64`; connector `0` is the input source and destinations are `1..N`.
   - Uses a single-writer group-commit loop (SQLite) for deterministic, crash-safe write-ahead commits.
2. **Message Log Archives (Zstd-compressed Apache Parquet):**
   - Partitioned by flow and UTC flush date:
     ```text
     <data_dir>/parquet/flow_id=<id>/date=YYYY-MM-DD/part-<ulid>.parquet
     ```
   - Written to `.tmp`, `fsync`ed, atomically renamed, and registered in the catalog in the same SQLite transaction that removes the flushed live rows.
   - Row granularity: one row per connector message, sorted by `(ts_ns, message_id, connector_id)`.
   - Row-group sizing defaults to **4,096 rows** with per-row-group min/max footer bounds for fast pruning without scanning row payloads.
   - Catalog API exposes `rows` and `size_bytes` per segment (rendered in Viewer Operations and Designer Administration Storage).
3. **Content-Addressed Blob Store (`<data_dir>/blobs/sha256`):**
   - Stores large attachments and DICOM/FHIR bulkdata outside Parquet rows, referenced via:
     ```text
     joy-connect-blob:sha256/<64-hex>[?size=<bytes>&type=<media-type>]
     ```
   - AES-256-GCM encrypted at rest, deduplicated by SHA-256, leased during ingest (`Put` → `Link` inside the writer transaction), and garbage-collected when unreferenced after retention/tombstone `Unlink`.

### 1.1 Flush Eligibility

A message becomes flush-eligible once **every** connector row is eligible:

| Row status | Flush-eligible when |
| --- | --- |
| `SENT`, `FILTERED` | Immediately |
| `ERROR` | Immediately (default `error_hold = 0s`), unless blocking a paused ordering key (`live_ordering_paused_keys`) or inside a configured `error_hold` window. Archived `ERROR` rows remain reprocessable from Parquet. |
| `QUEUED`, `PENDING`, `RECEIVED`, `TRANSFORMED` | Never (still in flight) |

The entire message flushes together into a single Parquet file so detail views read one file.

---

## 2. Parquet Schema, Compression & Encryption

### 2.1 Fixed Envelope Columns

| Column | Parquet type | Encoding | Notes |
| --- | --- | --- | --- |
| `message_id` | `INT64` | plain | Per-flow monotonic ID |
| `connector_id` | `INT32` | plain | `0` = input source |
| `connector_name` | `UTF8` | RLE dict | |
| `ts_ns` | `INT64` | delta | Receive time (UTC ns); primary time-pruning key |
| `completed_ts_ns` | `INT64` | delta | |
| `status` | `UTF8` | RLE dict | `SENT`, `FILTERED`, `ERROR`, … |
| `message_type` | `UTF8` opt. | RLE dict | e.g. `ADT^A01`, XML root, or FHIR `resourceType` |
| `original_message_id` | `INT64` opt. | plain | Set for reprocessed/resent messages |
| `send_attempts` | `INT32` | plain | |
| `server_id` | `UTF8` | RLE dict | |
| `error_trace` | `UTF8` opt. | zstd | |
| `maps_json` | `UTF8` opt. | zstd | |
| `raw`, `processed_raw`, `transformed`, `encoded`, `sent`, `response`, `response_transformed` | `BYTE_ARRAY` opt. | zstd | Unstored stages stay `NULL` |

Payload columns occupy separate column chunks so metadata-only queries never read or decompress payload bytes.

### 2.2 Dynamic Metadata Columns & Schema Evolution

- Each flow's declared metadata columns (`string`, `int`, `double`, `bool`, `timestamp`) become optional typed Parquet columns.
- Adding new columns is backwards-compatible (missing columns in older files read as `NULL`). Incompatible type changes are rejected on save and GitOps import.

### 2.3 Encryption at Rest

When enabled per flow:
- Payload columns are stored as `nonce ‖ AES-256-GCM(zstd(payload))` (envelope key ID stored in Parquet key-value metadata; Parquet-level compression disabled on ciphertext).
- Envelope and metadata columns stay plaintext to preserve pruning unless `encrypt_metadata` is enabled (which replaces Bloom/min-max pruning with keyed HMAC equality tokens).
- Live-store payloads use the same keyring. Keys rotate via `joy-connect-engine secrets rekey` (see [operations.md](operations.md) §2).

---

## 3. Fast Pruned Search Execution

The searcher (`internal/search`) combines live rows with Parquet archive segments while enforcing `message:read_content` PHI gating:

1. **Ordered Row-Group Scanning & Footer Pruning:** reads Parquet footer bounds (`ts_ns`, `message_id`, `status`, indexed metadata columns) and Bloom filters to skip non-matching files and row groups entirely.
2. **Columnar Reads & Phase A/B Late Materialization:** Phase A reads only filter/sort/key columns (`ReadColumnar`) with a compact row buffer; Phase B (`ReadColumnarAt`) materializes payload columns only for the final page rows.
3. **Top-K Watermark Early-Stop:** once enough sorted candidates satisfy the page window, scanning stops early instead of reading older row groups.
4. **Fast Paging (`skip_count`):** skips full matching-row counting on normal page loads (Viewer exposes an on-demand **Count** button). Cursor pushdown is gated on `skip_count` so exact page totals never drift.
5. **Server-Side Sorting:** supports `sort_by` and `sort_dir` (`asc` | `desc`) across all pages (not just the current page slice).
6. **Multi-Condition Filtering:**
   - Protocol-agnostic top bar: Start/End time (`All day`), Status, and quick Payload contains (marked **Slow** when scanning unindexed payload content).
   - Advanced Search: connector selection, ID / original ID / attempts ranges, Has Error / Has Attachment flags, **Metadata Filters** dropdown (always including `message_type`) with `AND` / `OR` (`pred_logic`), operators (`eq`, `contains`, `prefix`, `in`, `gt`, `ge`, `lt`, `le`, `not_null`, `is_null`), ignore-case toggle, and multi-stage payload predicates backed by optional stage trigram indexes (`payload_trigram_stages`).
7. **PHI Gating:** without `message:read_content`, payload columns are stripped and payload predicates/projections are rejected with `403`. When `security.require_access_reason = true`, reading payloads requires `X-Access-Reason`.

---

## 4. Content Presets, Retention, Erasure & Compaction

- **Storage presets** (per flow): control which content stages (`raw`, `processed_raw`, `transformed`, `encoded`, `sent`, `response`, `response_transformed`) and maps persist to Parquet. The live store always keeps what the pipeline needs until flush.
- **Compaction:** merges small time-ordered Parquet segments (appending/sorting by `ts_ns`), drops tombstoned rows, and atomically replaces inputs via `joy-connect.compaction_of` metadata.
- **Erasure (tombstones):** `DELETE /api/v1/flows/{id}/messages` (requires `message:erase`, audited) or `joy-connect-engine storage purge` writes tombstones, deletes live rows atomically, and rewrites affected Parquet/trigram segments.
- **Reprocess / resend:** always creates a **new** message (`original_message_id` pointing to the source) with history preserved immutable.

---

## 5. Crash-Recovery Invariants & CLI Tools

1. A message lives in **exactly one** place: live store or Parquet archive (+ catalog). Live rows delete in the same SQLite transaction that commits catalog entries after the Parquet file is `fsync`ed and renamed.
2. On startup, the engine removes leftover `*.parquet.tmp` files and reconciles orphan Parquet files (including `joy-connect.compaction_of` outputs).
3. Reads deduplicate any duplicate `(message_id, connector_id)` rows preferring the newest `created_at`.
4. Maintenance commands (see [operations.md](operations.md) §3):
   - `joy-connect-engine storage verify`
   - `joy-connect-engine storage rescan`
   - `joy-connect-engine storage reindex [--flow <id>]`
   - `joy-connect-engine storage compact [--flow <id>]`
   - `joy-connect-engine storage purge --flow <id> --ids <id1,id2>`
