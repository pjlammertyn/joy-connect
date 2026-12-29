# Package spec: `internal/msglog`, `internal/search`, catalog in `internal/store/sqlite`

Parent: `SPEC.md` §8 (Storage), §9 (API), §14 (targets), §15 (tests). This file is the **authoritative contract** for the catalog DDL, Bloom filter algorithm, flush/compaction protocols and search semantics; where it differs from SPEC.md, this file wins and SPEC.md must be amended (the amendments listed in §15 below have already been applied to SPEC v0.2).
Status: Draft v0.1. This is the riskiest subsystem; the oracle tests in §13 are its main acceptance criterion.

---

## 1. Scope and principles

In scope: writing completed messages to immutable Parquet files, the SQLite catalog describing those files, Bloom filters/statistics, searching (live store + Parquet) with pruning, late materialization, pagination, compaction, retention, tombstones, reindex, rescan and crash recovery.

Out of scope: the live store's queue logic (engine), HL7/JSON/XML parsing, API handlers (they call the interfaces in §2).

Principles (each is testable):

1. **Immutability.** A Parquet file is never modified after its catalog row exists. Change = new file + catalog swap.
2. **Atomic visibility.** A message is visible to search either from the live store or from the message log, never both missing, never (visibly) duplicated.
3. **No false negatives.** Pruning (catalog, stats, Bloom) may only remove files/rows that provably cannot match. Search result ≡ brute-force scan (§13.1).
4. **Footer self-description.** Every file carries enough key/value metadata to rebuild its catalog rows (`joy-connect storage rescan`, §10.4); the catalog is a cache, files are the source of truth for archived data.
5. **Bounded resources.** Flush, compaction and search each have explicit memory/concurrency limits and never starve ingest (§12).
6. **Library isolation.** All `parquet-go` use sits behind `internal/msglog` interfaces; nothing else imports it (risk R10).

---

## 2. Interfaces

```go
package msglog

type FieldType uint8 // String, Int, Double, Bool, Timestamp (int64 ns since epoch UTC)

type Value struct { // typed metadata value; Null means SQL NULL / Parquet null
    Type FieldType
    Null bool
    S    string
    I    int64   // Int, Timestamp (ns), Bool (0/1)
    F    float64
}

type FieldDef struct {
    Name       string
    Type       FieldType
    Indexed    bool
    CaseInsens bool
    Sensitive  bool // disables min/max string stats in the catalog
}

type Schema struct {
    FlowID  string
    Version int
    Fields  []FieldDef // active fields in stable order (by added_at, name)
}

type Row struct { // one node message (input, internal, or output node visited by a message)
    MessageID, OriginalMessageID int64 // OriginalMessageID 0 = none
    NodeSeq        int32               // topological visit order for this message (0 = triggering input)
    NodeID         string              // stable node id within the Flow DAG
    NodeKind       string              // "input" | "internal" | "output"
    NodeName       string
    TsNs, CompletedTsNs int64
    Status         string
    MessageType    *string
    SendAttempts   int32
    ServerID       string
    ErrorTrace     *string
    MapsJSON       *string
    Payloads       [7][]byte // raw, processed_raw, transformed, encoded, sent, response, response_transformed; nil = NULL
    Meta           map[string]Value // by field name; absent = NULL
}

type FileInfo struct { // returned by writer; mirrors the catalog row
    FileID, Path string
    SchemaVersion int
    MinTs, MaxTs, MaxCompletedTs int64
    MinMessageID, MaxMessageID   int64
    Rows, Messages int
    SizeBytes      int64
    StatusMask     uint32
    HasErrors      bool
    Fields         []FieldStats
    Trigrams       []TrigramStats // one per configured payload_trigram_stages (empty if encrypted/disabled)
}

type Writer interface {
    // WriteFile writes rows (any order; the writer sorts) to a temporary file, fsyncs it, and returns
    // its FileInfo. It does NOT rename or register it; see Commit/Abort.
    WriteFile(ctx context.Context, s Schema, rows []Row, o WriteOptions) (*PendingFile, error)
}
type PendingFile struct{ Info FileInfo; /* tmp path */ }
func (p *PendingFile) Commit() error // fsync dir + atomic rename tmp -> final; idempotent
func (p *PendingFile) Abort() error  // remove tmp

type Reader interface {
    Open(path string) (File, error)
}
type File interface {
    Schema() FileSchema            // from the footer: columns present, key/values
    RowGroups() []RowGroupInfo
    ReadColumn(rg int, col string, dst *Column) error // decoded column chunk for one row group
    ReadPayload(rg int, col string, rows []int, dst [][]byte) error // late materialization
    Close() error
}
```

```go
package search

type Query struct {
    FlowID   string
    From, To    int64           // ts_ns, inclusive/exclusive: [From, To)
    Status      []string        // empty = any
    Connector   []string        // names; empty = any
    MessageType []string        // exact match on envelope message_type; empty = any
    Preds       []Pred          // AND of metadata predicates
    Payload     *PayloadPred    // optional
    Direction   Dir             // Desc (default) | Asc
    Limit       int             // 1..1000
    Cursor      string          // opaque; "" = start
    Project     []string        // columns to return (envelope/meta/payload stages)
    Budget      Budget
}

type Pred struct { Field string; Op Op; Values []Value } // Op: Eq, In, Lt, Le, Gt, Ge, Between, Prefix, Contains, IsNull, NotNull
type PayloadPred struct { Stage string; Contains string; CaseInsensitive bool } // Regex later

type Budget struct { MaxPayloadBytes int64; MaxFilesOpened int; Timeout time.Duration }

type Result struct { Rows []Hit; NextCursor string; Truncated bool; Stats Stats }
type Stats struct {
    LiveRows, FilesConsidered, FilesPrunedStatus, FilesPrunedField, FilesPrunedBloom, FilesPrunedTrigram int
    FilesOpened, RowGroupsRead, RowGroupsSkipped, RowsMatchedMeta, RowsMatchedPayload int
    BytesRead, PayloadBytesDecompressed int64
    Elapsed time.Duration
}
func (s *Searcher) Search(ctx context.Context, q Query) (*Result, error)
func (s *Searcher) Get(ctx context.Context, flowID string, messageID int64, project []string) ([]Hit, error) // all connector rows
```

---

## 3. File format (`format_version = 1`)

### 3.1 Path and naming

`<data_dir>/flow_id=<uuid>/date=<YYYY-MM-DD>/part-<ulid>.parquet` (date = UTC date of **flush** or of compaction output; unrelated to `ts_ns`). `<ulid>` is also the `file_id`. Temporary file: same name + `.tmp`. Directories are created `0700`, files `0600`.

### 3.2 Columns (fixed order, then dynamic columns in `Schema.Fields` order)

| # | Column | Parquet physical / logical | Repetition | Encoding | Compression |
|---|---|---|---|---|---|
| 1 | `message_id` | INT64 | required | DELTA_BINARY_PACKED | zstd |
| 2 | `node_seq` | INT32 | required | RLE_DICTIONARY | zstd |
| 3 | `node_id` | BYTE_ARRAY / STRING | required | RLE_DICTIONARY | zstd |
| 4 | `node_kind` | BYTE_ARRAY / STRING | required | RLE_DICTIONARY | zstd |
| 5 | `node_name` | BYTE_ARRAY / STRING | required | RLE_DICTIONARY | zstd |
| 4 | `ts_ns` | INT64 | required | DELTA_BINARY_PACKED | zstd |
| 5 | `completed_ts_ns` | INT64 | required | DELTA_BINARY_PACKED | zstd |
| 6 | `status` | BYTE_ARRAY / STRING | required | RLE_DICTIONARY | zstd |
| 7 | `message_type` | BYTE_ARRAY / STRING | optional | RLE_DICTIONARY | zstd |
| 8 | `original_message_id` | INT64 | optional | PLAIN | zstd |
| 9 | `send_attempts` | INT32 | required | PLAIN | zstd |
| 10 | `server_id` | BYTE_ARRAY / STRING | required | RLE_DICTIONARY | zstd |
| 11 | `error_trace` | BYTE_ARRAY / STRING | optional | PLAIN | zstd |
| 12 | `maps_json` | BYTE_ARRAY / STRING | optional | PLAIN | zstd |
| 13–19 | `raw`, `processed_raw`, `transformed`, `encoded`, `sent`, `response`, `response_transformed` | BYTE_ARRAY | optional | PLAIN | zstd (or UNCOMPRESSED when encrypted, §3.5) |
| 20+ | dynamic metadata | per §3.3 | optional | dictionary for strings (fallback PLAIN when dictionary exceeds 1 MiB), PLAIN/delta for numbers | zstd |

Payload columns are **separate column chunks** and must never be co-located with metadata columns in one chunk (inherent to Parquet; stated because the search design depends on it).

### 3.3 Dynamic column types

| `FieldType` | Parquet |
|---|---|
| String | BYTE_ARRAY / STRING |
| Int | INT64 |
| Double | DOUBLE |
| Bool | BOOLEAN |
| Timestamp | INT64 / TIMESTAMP(unit=NANOS, isAdjustedToUTC=true) |

Reserved column names (user fields may not use them): all fixed names in §3.2, plus any name starting with `joyconnect_`.

### 3.4 Layout rules

- Rows sorted by `(ts_ns ASC, message_id ASC, connector_id ASC)`.
- Row group target: `row_group_rows` (default 16,384) rows **or** 64 MiB uncompressed, whichever first. Page size 1 MiB target for payload columns, 64 KiB for metadata columns.
- Page-level statistics and column/offset indexes written for all non-payload columns (if the library supports them; otherwise row-group min/max only — see §14 checklist).
- Dictionary-encoded string columns fall back to PLAIN within a row group when the dictionary page exceeds 1 MiB.

### 3.5 Encrypted flows

When `encrypt_content` is on for a flow: each non-NULL payload value is stored as `0x01 ‖ key_id(4 bytes, LE) ‖ nonce(12) ‖ AES-256-GCM(zstd(plaintext))` with additional data `flow_id ‖ file_id ‖ column ‖ message_id ‖ connector_id`; those columns use `UNCOMPRESSED`. With `encrypt_metadata`, selected metadata fields are stored as `0x01 ‖ key_id ‖ HMAC-SHA256(key_h, normalized value)` (equality-only; no min/max/prefix/contains; Bloom built over the HMAC token). Key ids resolve through `internal/secrets`; unknown key id → row unreadable (`ErrKeyUnavailable`), search skips payload predicates on it and reports `Stats.UndecryptableRows`.

### 3.6 Footer key/value metadata (mandatory)

| Key | Value |
|---|---|
| `joyconnect.format_version` | `1` |
| `joyconnect.file_id` | ulid |
| `joyconnect.flow_id` | uuid |
| `joyconnect.schema_version` | int |
| `joyconnect.fields` | JSON array of `FieldDef` (name, type, indexed, case_insens, sensitive) active when written |
| `joyconnect.min_ts`, `joyconnect.max_ts`, `joyconnect.max_completed_ts` | int64 |
| `joyconnect.min_message_id`, `joyconnect.max_message_id` | int64 |
| `joyconnect.rows`, `joyconnect.messages` | int |
| `joyconnect.status_mask` | uint32 |
| `joyconnect.created_at` | int64 ns |
| `joyconnect.enc_key_id` | present only when encrypted |
| `joyconnect.stats` | JSON: per field `{null_count, distinct_est, min, max, bloom_bits, bloom_k}` (Bloom bytes are **not** stored in the footer; `rescan` recomputes them by reading the column) |
| `joyconnect.generator` | `joy-connect/<version>` |

---

## 4. Flush protocol

### 4.1 Trigger and selection

Per flow, the flusher wakes every `flush_interval` (default 10 s) and whenever the live store signals ≥ `flush_max_bytes` of flush-eligible content. To avoid tiny fragmented Parquet files on low-throughput flows, the background loop configures `MinMessages` (1,000 eligible messages) and `MaxAge` (2 min oldest eligible message age): a periodic flush proceeds only once either threshold is reached (manual `POST /api/v1/storage/flush` leaves `MinMessages=0` and flushes immediately). It selects **whole messages** (SPEC §8.3) in ascending `(received_ts, message_id)` order up to `flush_max_bytes` (uncompressed payload) or `flush_max_rows` (default 500,000):

```sql
-- message m is flush-eligible iff all its connector messages are eligible
SELECT m.message_id FROM live_messages m
WHERE m.flow_id = ? AND NOT EXISTS (
  SELECT 1 FROM live_connector_messages c
  WHERE c.flow_id = m.flow_id AND c.message_id = m.message_id
    AND NOT ( c.status IN ('SENT','FILTERED')
              OR (c.status = 'ERROR'
                  AND NOT EXISTS (
                    SELECT 1 FROM live_ordering_paused_keys pk
                    WHERE pk.flow_id = c.flow_id AND pk.node_id = c.node_id AND pk.message_id = c.message_id )
                  AND (c.resolved = 1 OR :error_hold_ns <= 0 OR c.updated_at_ns < :now_ns - :error_hold_ns)) ) )
ORDER BY m.received_ts_ns, m.message_id LIMIT :batch;
```

(`live_connector_messages.resolved` is set by the "resolve" operator action.) Flows with `Disabled` storage preset skip the Parquet step: eligible messages are simply deleted from the live store (after counters are updated).

### 4.2 Steps (one transaction boundary marked ★)

```
1. Read the selected messages (rows, content, maps, metadata) via a reader connection (snapshot).
2. Apply the flow's stage selection: unselected payload stages -> NULL; apply encryption (§3.5).
3. Build Schema from flow_schema_fields (active fields at this instant) -> schema_version.
   Coerce each live metadata value to the column type (§5); failures -> NULL + counter.
4. WriteFile -> <dir>/part-<ulid>.parquet.tmp ; compute FileInfo, stats, metadata Bloom filters, and payload trigram Bloom filters (§6.7, when enabled and flow is not encrypted) ; fsync file.
5. PendingFile.Commit(): rename tmp -> final ; fsync directory.
6. ★ ONE SQLite write transaction (writer goroutine):
     INSERT parquet_files, parquet_file_fields (incl. blooms), parquet_file_trigrams (if any)
     DELETE live_content/live_maps/live_metadata/live_connector_messages/live_messages
            for exactly the (flow_id, message_id) set written in step 4
     UPDATE flow_stats (flushed counters)
   COMMIT.
7. Emit metrics; signal search cache invalidation (§8.9).
```

Failure handling:

| Failure point | State afterwards | Recovery |
|---|---|---|
| before step 5 | only `.tmp` exists | startup deletes `*.tmp`; messages still live |
| after step 5, before COMMIT of step 6 (crash) | final file exists, **no** catalog row, messages still live | startup `adopt-or-delete` (§10.3): file registered only if its footer is valid; **then** the live rows for its `(message_id, connector_id)` set are deleted in the same adoption transaction (so no duplicates); otherwise file deleted |
| COMMIT succeeded | consistent | — |
| step 4 fails (I/O error, disk full) | `.tmp` removed, messages remain live, `flush_failures_total++`, exponential backoff 1 s→5 min, alert `flush_stalled` after 5 min | ingest continues until live store limits (`live_max_bytes`) then back-pressure |

The live-store rows are only deleted when the catalog insert succeeded; the opposite order can never lose data.

### 4.3 Duplicate protection

Adoption (4.2, row 2) and a crash after COMMIT can never produce two catalog rows for the same message because `(flow_id, message_id, connector_id)` keys are removed from the live store in the same transaction as the catalog insert. Compaction (§9) is the only other producer of rows and handles duplicates by key (§9.3).

---

## 5. Metadata value coercion at flush

Values reach the live store typed (validated when the script called `ctx.metadata:set`, SPEC §5.3). At flush they are coerced to the **current** column type; a value whose stored `Type` differs (field re-typed via new field name makes this rare) is converted using:

| From → To | Rule |
|---|---|
| any → String | decimal text for numbers (`strconv`, no exponent for ints), `true/false`, RFC 3339 for timestamps |
| String → Int | `strconv.ParseInt(trim(s), 10, 64)`; failure → NULL |
| String → Double | `strconv.ParseFloat`; NaN/Inf → NULL |
| String → Bool | `true/false/1/0/yes/no` case-insensitive; else NULL |
| String → Timestamp | HL7 TS (`hl7v2.ParseTS`), RFC 3339, or integer unix seconds; else NULL |
| Int ↔ Double | exact conversion; non-integral double → Int is NULL |
| Bool → Int | 0/1 |

Failures increment `msglog_coercion_failures_total{field}` and never abort a flush.

---

## 6. Bloom filters and statistics

### 6.1 Normalization

For field `f` with value `v`: `norm(v) = strings.ToLower(v)` if `CaseInsens`, else `v`. No trimming, no Unicode normalization. For Int/Timestamp/Bool fields the key is the decimal ASCII form of the integer (`strconv.FormatInt`), Bool as `0`/`1`. Double fields are **not** Bloom-indexed (min/max only). With `encrypt_metadata`, the key is the HMAC token bytes (hex-encoded string).

### 6.2 Hash

```
h1 = FNV-1a-64(norm(v))                         // offset 0xcbf29ce484222325, prime 0x100000001b3
h2 = splitmix64(h1) | 1                         // splitmix64: x += 0x9e3779b97f4a7c15; z = x;
                                                //   z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9;
                                                //   z = (z ^ (z >> 27)) * 0x94d049bb133111eb; return z ^ (z >> 31)
position_i = (h1 + i * h2) mod 2^64, then mod m  // i = 0 .. k-1, all arithmetic mod 2^64
```

Bit `p` lives in byte `p / 8`, bit `p % 8` (LSB first).

### 6.3 Sizing

Given `n` = distinct values in the file for that field and target false-positive rate `p` (default 0.01):

```
m = ceil(-n * ln(p) / (ln 2)^2) ; round m up to a multiple of 64 ; m >= 64
k = clamp(round(m / n * ln 2), 1, 16)
```

If `m/8` exceeds `max_bytes_per_field` (default 256 KiB), no Bloom is stored (`bloom = NULL`); the file is a candidate for every equality predicate on that field.

### 6.4 Serialization (catalog `bloom` BLOB)

```
byte 0      version = 1
byte 1      k
bytes 2..5  m (uint32, little-endian)
bytes 6..   bit array, ceil(m/8) bytes, little-endian bit order as above
```

### 6.5 Golden vectors (verified; implementations must match)

| Input | FNV-1a-64 |
|---|---|
| `""` | `0xcbf29ce484222325` |
| `"a"` | `0xaf63dc4c8601ec8c` |
| `"foobar"` | `0x85944171f73967e8` |
| `"987654"` | `0x4f2060b32e20d474` |
| `"MSG00001"` | `0xfd27233f58a4eb69` |

Positions for `k=7`, `m=1024`:

| Value | h1 | h2 | positions |
|---|---|---|---|
| `"987654"` | `0x4f2060b32e20d474` | `0xece9ed9cfb43ef67` | `116, 987, 834, 681, 528, 375, 222` |
| `"a"` | `0xaf63dc4c8601ec8c` | `0x5f29c2aadd9b8527` | `140, 435, 730, 1, 296, 591, 886` |

Sizing (`p = 0.01`): `n=1 → m=64,k=16`; `n=100 → m=960,k=7`; `n=10,000 → m=95,872,k=7` (11,984 bytes ≈ 12 KB); `n=1,000,000 → m=9,585,088,k=7` (≈ 1.2 MB, above the default cap → no Bloom).

### 6.6 Statistics per field per file (`parquet_file_fields`)

| Stat | Rule |
|---|---|
| `null_count` | exact |
| `distinct_est` | exact up to 2,000,000 distinct (hash set of 64-bit hashes); above that stored as `-1` (unknown) and Bloom skipped |
| `min_i/max_i` | Int, Timestamp, Bool: exact int64 |
| `min_f/max_f` | Double: exact; NaN excluded |
| `min_s/max_s` | String: bytewise; `min_s` = min value truncated to 64 bytes (a prefix is ≤ the value, so still a lower bound); `max_s` = max value if ≤ 64 bytes, else its first 64 bytes followed by `0xFF` (still an upper bound). Omitted (NULL) when `Sensitive` or encrypted |
| bloom | per §6.2–6.4, only when `Indexed` and not over the cap |

System fields `message_type` and `connector_name` get `parquet_file_fields` rows automatically (indexed, case-sensitive, Bloom if cardinality allows; they are low-cardinality, so filters are tiny).

### 6.7 Trigram Bloom filters for payload full-text search (`parquet_file_trigrams`)

Per flow, `payload_trigram_stages` selects which stored payload stages are trigram-indexed (default `["raw"]` when `raw` is stored and `encrypt_content` is `false`; `[]` disables). Allowed stage names: `raw`, `processed_raw`, `transformed`, `encoded`, `sent`, `response`, `response_transformed`.

**PHI / encryption invariant:** When `encrypt_content` is `true` on a flow, trigram Bloom generation is **strictly disabled** (no `parquet_file_trigrams` rows are written, and `reindex` rejects trigram requests on encrypted flows) so plaintext payload trigrams are never leaked into the SQLite catalog.

**Normalization and extraction (zero false negatives):**
1. Transform each non-NULL payload byte slice for the stage with ASCII-only lower-casing (`'A'..'Z' -> 'a'..'z'`; all other bytes unchanged). This transform is strictly 1:1 and byte-length preserving on both UTF-8 and legacy encodings (ISO-8859-1, windows-1252).
2. Extract all overlapping 3-byte trigrams `b[i : i+3]` for `0 <= i <= len(b)-3`, deduplicated per file (`trigram_count` = distinct trigrams in the file for that stage). Payloads shorter than 3 bytes contribute no trigrams.
3. Hash each 3-byte trigram with the exact algorithm in §6.2 (`FNV-1a-64` + `splitmix64`) and serialize with §6.4.

**Sizing and cap:**
- Sized with §6.3 using `n = trigram_count` and target per-trigram FPR `p = bloom.trigram_false_positive_rate` (default `0.05`, ≈ 6.2 bits/trigram; a 5-byte query tests 3 trigrams for ≈ 0.0125 % combined FPR, and a 256 KiB cap holds ~330,000 distinct trigrams).
- If `m/8` exceeds `bloom.trigram_max_bytes_per_stage` (default `256 KiB`), store `bloom = NULL` (`trigram_count` still recorded, `joyconnect_msglog_trigram_bloom_oversize_total++`); the file remains a candidate for every payload query on that stage.

---

## 7. Catalog (authoritative DDL)

```sql
CREATE TABLE parquet_files (
    file_id          TEXT PRIMARY KEY,
    flow_id          TEXT NOT NULL,
    file_path        TEXT NOT NULL,            -- relative to data_dir
    schema_version   INTEGER NOT NULL,
    min_ts           INTEGER NOT NULL,
    max_ts           INTEGER NOT NULL,
    max_completed_ts INTEGER NOT NULL,
    row_count        INTEGER NOT NULL,
    message_count    INTEGER NOT NULL,
    min_message_id   INTEGER NOT NULL,
    max_message_id   INTEGER NOT NULL,
    file_size_bytes  INTEGER NOT NULL,
    status_mask      INTEGER NOT NULL,         -- bit i = status with ordinal i present (§7.1)
    has_errors       INTEGER NOT NULL,
    state            TEXT NOT NULL DEFAULT 'active',   -- active | obsolete
    obsolete_at      INTEGER,
    replaced_by      TEXT,                      -- file_id of compaction output
    created_at       INTEGER NOT NULL,
    format_version   INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX idx_pf_flow_time ON parquet_files(flow_id, state, min_ts, max_ts);
CREATE INDEX idx_pf_flow_msg  ON parquet_files(flow_id, state, min_message_id, max_message_id);

CREATE TABLE parquet_file_fields (
    file_id TEXT NOT NULL REFERENCES parquet_files(file_id) ON DELETE CASCADE,
    field_name TEXT NOT NULL,
    null_count INTEGER NOT NULL, distinct_est INTEGER,
    min_i INTEGER, max_i INTEGER, min_f REAL, max_f REAL, min_s BLOB, max_s BLOB,
    bloom BLOB, bloom_k INTEGER, bloom_bits INTEGER,
    PRIMARY KEY (file_id, field_name)
) WITHOUT ROWID;

CREATE TABLE parquet_file_trigrams (
    file_id       TEXT NOT NULL REFERENCES parquet_files(file_id) ON DELETE CASCADE,
    stage         TEXT NOT NULL,              -- 'raw' | 'processed_raw' | 'transformed' | 'encoded' | 'sent' | 'response' | 'response_transformed'
    trigram_count INTEGER NOT NULL,
    bloom         BLOB,                       -- NULL if over trigram_max_bytes_per_stage
    bloom_k       INTEGER,
    bloom_bits    INTEGER,
    PRIMARY KEY (file_id, stage)
) WITHOUT ROWID;

CREATE TABLE message_tombstones (
    flow_id    TEXT NOT NULL, message_id INTEGER NOT NULL,
    node_id    TEXT,                          -- NULL = whole message
    created_at INTEGER NOT NULL, reason TEXT,
    PRIMARY KEY (flow_id, message_id, node_id)
) WITHOUT ROWID;
```

### 7.1 Status ordinals

`RECEIVED=0, FILTERED=1, TRANSFORMED=2, SENT=3, QUEUED=4, ERROR=5, PENDING=6`; `status_mask` bit `1<<ordinal`. Only terminal statuses occur in files, but all ordinals are reserved.

---

## 8. Search semantics

### 8.1 Predicate semantics (SQL-like, NULL-aware)

- A row matches `Preds` iff **every** predicate is true. A predicate on a NULL value is **false**, except `IsNull`.
- `Eq`/`In`: exact comparison on the field's type (after `norm` for case-insensitive string fields: both sides lower-cased). `Lt/Le/Gt/Ge/Between` on Int/Double/Timestamp (and bytewise on String). `Prefix`/`Contains` on String only (`Contains` case follows the field's `CaseInsens`).
- Fields that do not exist in a file's schema are NULL for every row of that file.
- `Status`, `Connector`, `MessageType` are exact matches on envelope columns (OR within the list, AND across filters).
- `PayloadPred`: byte-substring on the selected stage column (default `raw`); NULL stage → false. `CaseInsensitive` uses ASCII/Unicode simple folding (`bytes.EqualFold`-compatible, implemented by lower-casing both when valid UTF-8).
- Tombstoned rows (`message_tombstones` with matching `message_id` and `connector_id` NULL or equal) never match anywhere (live or archived).

### 8.2 Pruning rules (which files may be skipped)

A file is skipped for a predicate **only** if the rule proves no row can match:

| Predicate | Catalog rule |
|---|---|
| time | skip if `max_ts < From` or `min_ts >= To` |
| status filter | skip if `status_mask & wanted == 0` |
| `Eq/In` on field F (Bloom exists) | skip if no value in the set passes the Bloom test |
| `Eq/In/Between/Lt…` on F with min/max | skip if the value range cannot intersect `[min,max]` (strings bytewise, with the truncation rules of §6.6) |
| `Prefix p` on String F | skip if `max_s < p` or `min_s > p‖0xFF…` (bytewise); not applicable if stats missing |
| `IsNull` | skip if `null_count == 0` |
| non-`IsNull` predicate on F | skip if F absent from the file's `joyconnect.fields` (**use `parquet_file_fields` row absence + file `schema_version`**) or `null_count == row_count` |
| metadata `Contains` | no catalog pruning |
| `PayloadPred` (`Contains`, `Stage`) | when `len(Contains) >= 3` AND (`!CaseInsensitive` OR `Contains` is pure ASCII) AND a non-NULL `parquet_file_trigrams` Bloom exists for `(file_id, Stage)`: skip if **any** 3-byte trigram of `asciiLower(Contains)` fails the Bloom test; otherwise no pruning (candidate) |
| encrypted/sensitive field | only the rules that remain valid (Eq via HMAC Bloom); encrypted flows never have trigram Blooms |

A missing `parquet_file_fields` row for an indexed field in a file written under an older schema is interpreted via the file's `schema_version`: if that version did not contain the field → "absent"; if it did but no row exists (reindex pending) → **no pruning** (candidate). A missing or NULL `parquet_file_trigrams` row for `(file_id, Stage)` always means **no pruning** (candidate).

### 8.3 Algorithm

```
Search(q):
  stats := Stats{}
  P0 live := liveStore.Query(q)                       // same predicates evaluated in SQL; bounded by live limits
  P1 files := SELECT ... FROM parquet_files WHERE flow_id=? AND state='active'
              AND max_ts >= :from AND min_ts < :to [AND status mask] ORDER BY max_ts DESC (Desc) / min_ts ASC (Asc)
  P2 for each file: apply §8.2 using parquet_file_fields rows loaded for the filtered fields only
        (single query: WHERE file_id IN (...) AND field_name IN (...))
        and, when q.Payload is eligible, parquet_file_trigrams for q.Payload.Stage
        (single query: WHERE file_id IN (...) AND stage = ?)
  P3 open surviving files with a worker pool (Budget.MaxFilesOpened, pool size = search.workers):
        per row group: skip if RG min/max stats exclude (when available)
        read only the columns needed for the predicates + ts_ns, message_id, connector_id
        evaluate -> matching row indexes (sorted)
        drop tombstoned / duplicate (message_id, connector_id) rows (§8.5)
  P4 for matching rows only (per row group): if q.Payload != nil -> ReadPayload(stage, rows) and test;
        then read remaining projected columns for rows that passed
  merge P0 + P4 streams in (ts_ns, message_id, connector_id) order (§8.4); apply Limit and Cursor
  // Implementation note: when SkipCount=true, live scanning streams message-aligned chunks with bulk
  // metadata/stage loaders (no N+1) and stops at Limit+1 matches; archive scanning stops opening files
  // once Limit+1 matches are strictly ahead of the next file's watermark. Covering index 0014
  // idx_live_messages_flow_ts_id backs time-ordered live scans, and a recursive CTE skip-scan fetches
  // distinct live_metadata keys.
```

### 8.4 Ordering, watermark and pagination

Total order key: `K = (ts_ns, message_id, connector_id)`; `Desc` is the reverse. Files overlap in time (error hold, compaction, late flushes), so rows cannot be emitted merely in file order. **Watermark rule (Desc):** a result row with key `K` may be emitted once every file not yet fully processed has `max_ts <= K.ts_ns` (for `Asc`: `min_ts >= K.ts_ns`). Files are opened in `max_ts DESC` order; the executor stops opening files as soon as `Limit` rows are emitted **and** the next unopened file's `max_ts` is below the last emitted key.

Cursor: base64url of `{version, K_last, direction, query_hash}`. The next page returns rows strictly after `K_last` in the chosen direction. A cursor whose `query_hash` differs from the new request's → `ErrCursorMismatch`. Pagination is stable under concurrent flush/compaction because the key is data-derived, not positional; a row moving from the live store to a file is still returned exactly once (§8.5).

### 8.5 Duplicates

Within a result stream, rows with the same `(message_id, connector_id)` are collapsed: live-store version wins over any file; between files, the file with the greatest `created_at` wins. (Duplicates only occur transiently during adoption/compaction windows.)

### 8.6 Budgets and truncation

`Budget.MaxPayloadBytes` (default `search.max_payload_bytes` = 2 GiB of **decompressed payload read**), `MaxCellBytes` (default 64 MiB per single decompressed payload cell — guards against crafted/corrupt Parquet zstd bombs), `MaxFilesOpened`, `Timeout`. When any is exhausted: stop opening files/row groups, return rows found so far with `Truncated = true` and a cursor that **resumes the scan** at the first unprocessed file/row group (cursor carries a `resume` section: last processed file `max_ts`/`file_id`, watermark). Truncated results make **no** claim of completeness; non-truncated results are complete for the requested range.

### 8.7 Message detail

`Get(flow, messageID)`: live store first; then `SELECT file_id, file_path FROM parquet_files WHERE flow_id=? AND state='active' AND min_message_id <= ? AND max_message_id >= ?`, open each candidate, locate rows via `message_id` column (row groups pruned by min/max when statistics exist; otherwise binary-search is **not** possible because rows are sorted by `ts_ns`, so read the `message_id` column of the file's row groups), return all connector rows with all stored stages. Tombstoned → `ErrNotFound`.

### 8.8 Access control hooks

`Query` carries `AllowPayload bool` (from the caller's role). When false: payload predicates → `ErrForbidden`; payload columns are never read nor projected; metadata/envelope only.

### 8.9 Caches

Optional small in-memory caches, all invalidated by a catalog generation counter bumped on every catalog change: (a) decoded Bloom filters (LRU, `search.bloom_cache_mb`, default 64), (b) `parquet_file_fields` rows for hot flows, (c) tombstone set per flow (loaded lazily; for > 1,000,000 tombstones fall back to per-batch SQL lookup). Caches never change results.

---

## 9. Compaction, retention, erasure, reindex

### 9.1 Compaction selection

Per flow and `date=` partition, `CompactFlow` with `Tiered: true` groups active files with `file_size_bytes < target_bytes` into size tiers (`< 4 MiB`, `4–32 MiB`, `32 MiB–target_bytes`, configurable via `CompactOptions.TierBoundaries`) so small recent flushes never repeatedly rewrite larger files. On the active UTC day, a tier compacts once it has ≥ `MinTierFiles` (default 6; or the top tier has ≥ 2 files totaling ≥ `target_bytes/2`). Past UTC day partitions finalize once into minimal `≤ target_bytes` files and stay untouched thereafter. Tombstone purges rewrite only the affected files inside their original `date=` partition. The background loop runs on startup and every 1 min (config `compaction.target_bytes`, default 256 MiB / fallback 64 MiB). Runs only inside `compaction.window` (if set), at low priority (§12).

### 9.2 Procedure

```
1. Choose inputs I (≤ max_inputs, default 64).
2. Stream-merge inputs by (ts_ns, message_id, connector_id), dedupe by key (newest created_at wins, §8.5),
   drop tombstoned rows, optionally null payload columns older than content_retention (v1.1),
   re-encode under the CURRENT flow schema (columns not in a file read as NULL; removed fields kept only if
   any input has them AND removal is not yet 'purged').
3. Write outputs (same WriteFile path as flush) ; compute stats, metadata Bloom, and payload trigram Bloom (§6.7) from the merged data ; Commit() each.
4. ★ One SQLite transaction: INSERT outputs' catalog rows (incl. `parquet_file_trigrams`); UPDATE inputs SET state='obsolete', obsolete_at=now, replaced_by=<first output id>.
5. After `grace` (default 10 min, and no running search holds a reference — tracked by a reader-count per file), delete obsolete files from disk, then prune their catalog rows (`Catalog.PruneObsoleteFiles`, cascading to `parquet_file_fields` and `parquet_file_trigrams`).
```

Crash points: before step 4 → outputs are orphans (adopt-or-delete at startup would *wrongly adopt* them while inputs are still active). Therefore outputs of compaction carry footer key `joyconnect.compaction_of = <comma-separated input file_ids>`; adoption **refuses** files with this key unless **all** listed inputs are missing or obsolete, in which case the adoption transaction also marks any still-active inputs obsolete (so the output is the winner) only if the output passes `verify`. Otherwise the output is deleted.

### 9.3 Duplicate handling

Merge dedupe by `(message_id, connector_id)`: newest `created_at` wins, ties broken by larger file_id. A unit test (§13.4) injects duplicates and asserts a single surviving row.

### 9.4 Retention

(Blob links: every path that makes a file obsolete — retention, purge, compaction drops — first calls `blob.Unlink(flow, message_ids_of_file)` in the same transaction; see `attachments.md` §5.4.)

Daily (and at startup) per flow: files with `max_completed_ts < now - retention_days` → `state='obsolete'`, then physical delete after `grace`. Retention `0` = keep forever. Retention is evaluated on `max_completed_ts` so files with held error rows are not dropped prematurely.

### 9.5 Tombstones and purge

`DELETE /messages` inserts tombstones (audited) and returns immediately; reads honour them at once. `joy-connect storage purge` (or the GUI) forces a rewrite of every active file that contains a tombstoned key (§9.2 with those files as inputs, tombstones applied); after a successful commit the tombstones whose rows no longer exist in any active file are deleted (verified by scan of the rewritten files' keys, not assumed).

### 9.6 Reindex

For `(flow, field)`: for each active file lacking an up-to-date `parquet_file_fields` row (or Bloom), read **only that column**, compute stats/Bloom, update the catalog row in a small transaction. For `(flow, stage)` trigram reindex (unencrypted flows only): for each active file lacking a `parquet_file_trigrams` row for `stage`, read only that payload column, compute the trigram Bloom (§6.7), and upsert the row. Idempotent; resumable; progress reported via the API.

---

## 10. Startup recovery and maintenance commands

### 10.1 Startup sequence

1. Open SQLite, apply migrations.
2. Delete `*.tmp` under `data_dir` older than 1 minute (or all at startup before listeners start).
3. **Orphan scan** (§10.3).
4. Mark live messages whose `resolved`/state is inconsistent (none expected) and log.
5. Verify catalog rows of the **newest 100 files per flow** exist on disk and sizes match; missing file → row marked `state='missing'`, alert, search reports `Stats.MissingFiles` (never silently ignored).
6. Start flusher, compactor, retention.

### 10.2 `joy-connect storage verify`

Checks (sampling configurable): catalog ↔ filesystem agreement; footer ↔ catalog (counts, min/max); Parquet footer parse; for a sample of files, recompute Bloom from the column and assert `catalog Bloom ⊇ truth` (no false negatives); tombstone/row consistency; schema-version continuity. Exit code non-zero on any failure; machine-readable JSON report.

### 10.3 Orphan scan (adopt-or-delete)

For each `part-*.parquet` not in `parquet_files`:
1. Parse footer; require `joyconnect.format_version`, matching `joyconnect.file_id` and `joyconnect.flow_id`; otherwise move to `data_dir/quarantine/` and alert.
2. If `joyconnect.compaction_of` present → rule in §9.2.
3. Else adopt: one transaction inserts catalog rows (recomputing Bloom/stats by reading columns) **and** deletes live rows for the file's `(message_id, connector_id)` keys.

### 10.4 `joy-connect storage rescan --flow X [--rebuild]`

Rebuilds catalog rows for all files of a flow from files alone (disaster recovery; also used after restoring only `data_dir`). Existing rows are replaced after verification. Live-store content cannot be recovered by rescan.

---

## 11. Observability

Metrics (names for the in-repo exposition): `joyconnect_msglog_flush_seconds`, `_flush_rows_total`, `_flush_bytes_total`, `_flush_failures_total`, `_flush_lag_seconds` (age of the oldest flush-eligible message), `_live_messages`, `_files{flow,state}`, `_data_bytes`, `_compaction_runs_total`, `_compaction_seconds`, `_bloom_oversize_total`, `_trigram_bloom_oversize_total`, `_coercion_failures_total`, `joyconnect_search_seconds`, `_search_files{phase="considered|pruned_status|pruned_field|pruned_bloom|pruned_trigram|opened"}`, `_search_bytes_read_total`, `_search_truncated_total`, `_search_active`.

Alerts (defaults): flush lag > 60 s; flush failures > 3 consecutive; data dir free space < 10 %; catalog file count growth > threshold per day (compaction not keeping up); missing file detected.

---

## 12. Resource limits and scheduling

| Resource | Default | Notes |
|---|---|---|
| Flush memory | `flush_max_bytes` × 2 | rows held once for sort + encode |
| Flush concurrency | 1 file per flow at a time, `flush_workers` (default 2) flows in parallel | |
| Compaction | 1 job at a time, I/O limited to `compaction.max_mb_per_s` (default 50) | pauses while flush lag > 30 s |
| Search workers | `search.workers` = NumCPU, `search.max_concurrent` = 4 | per-search memory ≤ `workers × (row_group_buffer)` ≈ 256 MiB soft cap |
| SQLite readers | shared reader pool; search uses at most 2 connections | writer goroutine never used by search |
| Ingest priority | Flush > ingest back-pressure signal > compaction > search payload scans | search yields (`runtime.Gosched`, bounded concurrency) under flush lag |

Disk full: flush fails safe (§4.2); the live store grows until `live_max_bytes` (default 10 GiB), then the engine applies back-pressure at sources and raises alert `storage_critical`.

---

## 13. Tests

### 13.1 Search equivalence oracle (the key gate)

- **Generator:** random flows (1–3 schema versions with added/removed fields, mixed types, case-insensitive flags), random messages (distributions: sequential IDs, random high-cardinality IDs, low-cardinality fields, NULLs, unicode strings, empty strings), random timestamps with overlap between flushes, tombstones, live (unflushed) rows, duplicates (adoption/compaction windows), encrypted and plain flows.
- **Oracle:** a brute-force evaluator over the full multiset of rows (no pruning, no Bloom) implementing §8.1.
- **Property:** for random `Query` values (all predicate ops, status/connector/message_type filters, payload predicates, both directions, random limits and page sizes), concatenating all pages equals the oracle result **exactly** (same rows, same order, no duplicates, no omissions). Run ≥ 10,000 random queries per CI run on ≥ 200 files, and a nightly 1,000,000-query run.
- **Pruning is real:** for queries with an indexed `Eq` on a high-cardinality field, assert `FilesOpened ≤ matches_files + ceil(0.02 × candidates) + 1` on average.
- Run the oracle after each of: flush, compaction, reindex, purge, schema change, restart (recovery).

### 13.2 Bloom and stats

- Golden vectors from §6.5 (hash, positions, sizing, serialization byte-for-byte).
- Property: **no false negatives** for 10⁶ random inserted/queried values per parameter set; measured FPR within [0.5p, 2p] for n ≥ 1,000.
- Trigram Bloom property (§6.7): **no false negatives** for random UTF-8 and arbitrary binary payloads across case-sensitive queries (≥ 3 bytes) and pure-ASCII case-insensitive queries (≥ 3 bytes); queries < 3 bytes and non-ASCII case-insensitive queries bypass trigram pruning; `encrypt_content = true` writes zero `parquet_file_trigrams` rows; oversize cap stores `bloom = NULL` and skips pruning.
- String min/max truncation property: for random strings (including > 64 bytes and bytes ≥ 0xF0), `min_s ≤ every value ≤ max_s`.
- Size-cap fallback produces `bloom = NULL` and no pruning.

### 13.3 Flush and crash matrix

Fault injection hooks at: after tmp write, after fsync, after rename, before catalog transaction, inside it (SQLite error), after commit. For each, kill the process (or panic the goroutine and re-open) and assert after restart: (a) every message is retrievable exactly once, (b) no `.tmp` files remain, (c) catalog ↔ files consistent (`verify`), (d) oracle equivalence. Also: disk-full simulation (write error), corrupted/truncated final file (quarantine), file deleted behind the engine's back (missing-file path).

### 13.4 Compaction

Row multiset preserved (minus tombstones and duplicates); crash at each step of §9.2 (including the adoption rule for outputs with `joyconnect.compaction_of`); concurrent searches during the catalog swap see consistent results; grace-period deletion respects open readers; deterministic output for identical inputs (same rows, same order; file ids differ).

### 13.5 Schema evolution

Scenarios: add field mid-day; remove field; add then re-add under a new name; toggle `indexed` (old files have no Bloom → no pruning, then `reindex` → pruning, results unchanged); type change attempt rejected; files with different `joyconnect.fields`; reads of a field absent in old files (Eq → skipped with zero I/O, `IsNull` → matches all rows of that file).

### 13.6 Pagination and ordering

Overlapping files, equal `ts_ns` across messages, cursor stability while flush/compaction run between pages, `Asc`/`Desc`, limit = 1 and 1000, truncated + resume cursors, cursor mismatch error.

### 13.7 Encryption

Plaintext never appears in files or catalog (grep-based test over data_dir); key rotation: old key id still readable; unknown key id → `UndecryptableRows` and no panic; `encrypt_metadata` Eq works via tokens, range/prefix rejected (`ErrUnsupportedPredicate`).

### 13.8 Performance benchmarks

Dataset generator (`joy-connect-bench gen-history`): configurable flows/rows; reference corpus **100 M rows, 50,000 files, ADT-like 1.5 KB payloads, 10 indexed metadata fields (2 high-cardinality)**.

| Benchmark | Target (reference machine, SPEC §14) |
|---|---|
| Flush 64 MiB batch | ≤ 3 s wall, ≤ 1 core average |
| Search: 24 h range + Eq on high-cardinality indexed field | p95 < 500 ms warm cache, < 1.5 s cold; catalog + Bloom phases < 50 ms |
| Search: Eq on low-cardinality field + limit 100 | p95 < 300 ms (early exit by watermark) |
| Search: payload-only rare substring ≥ 5 bytes over 24 h (trigram-indexed) | p95 < 1 s warm; ≥ 95 % of non-matching files pruned before open |
| Search: payload-only unprunable over 24 h (≈ 1 M rows, < 3 bytes or common) | streams first hits < 2 s; budget behaviour verified |
| Message detail by id | p95 < 200 ms |
| Compaction | ≥ 100 MB/s input per core |

CI runs a scaled-down corpus (1 M rows) for regression detection (> 25 % worse fails); the full corpus runs nightly.

### 13.9 Fuzzing

`FuzzBloomDecode`, `FuzzCursorDecode`, `FuzzFooterMetadata`, `FuzzQueryValidate`, and a structure-aware fuzzer that mutates catalog rows/footers and asserts no panic and no wrong results (only errors).

---

## 14. `parquet-go` spike checklist (must be completed in M0; results recorded in `docs/dependencies.md`)

Pin a version and demonstrate with compiled code that each item works; record the **exact API calls** and amend §3/§4 if behaviour differs:

| # | Capability | Required? | Fallback if missing |
|---|---|---|---|
| 1 | Build a schema at runtime from `FieldDef`s (no struct tags) and write rows | **Required** | Own writer via generic `Row` API; or reconsider library |
| 2 | Per-column compression (zstd) and encoding (dictionary, delta) | Required | Global zstd only; accept larger files |
| 3 | Footer key/value metadata read/write | **Required** | Sidecar `.meta.json` per file (changes §3.6 and atomic commit) |
| 4 | Read selected columns only, per row group | **Required** | — |
| 5 | Row group statistics (min/max/null_count) readable | Preferred | Rely on catalog stats only |
| 6 | Page index / `SeekToRow` for row-level payload reads | Preferred | Read whole payload chunk of matching row groups |
| 7 | Optional columns with null handling for all dynamic types | Required | — |
| 8 | Write determinism (same input → same bytes) | Nice | Compare logically in tests |
| 9 | Memory behaviour: writer of 64 MiB batch stays ≤ 3× batch | Required | Smaller batches |
| 10 | Transitive module count, licence, maintenance activity | **Gate**: must fit SPEC §2.2 budget | Evaluate alternatives or an in-repo minimal Parquet writer/reader restricted to this schema (documented trade-off) |
| 11 | TIMESTAMP(NANOS) logical type support | Preferred | INT64 with convention |

---

## 15. SPEC.md amendments (all applied in SPEC v0.2)

1. §8.6 DDL: added `min_message_id`/`max_message_id`; replaced `REAL` min/max with `min_i/max_i`, `min_f/max_f`, and `BLOB` `min_s/max_s` (applied).
2. §8.7: Bloom normalization is lower-casing only (no trimming); system fields catalogued (applied).
3. §8.6 now also carries `obsolete_at`, `replaced_by`, `format_version`, `state ∈ {active, obsolete, missing}`, and `connector_id` in tombstones; §8.3 has `live_connector_messages.resolved`; §8.12 references §9.2/§10.3 for compaction-output adoption (applied).

---

## 16. Acceptance criteria

The subsystem is done when:

1. The `parquet-go` spike (§14) is complete and the gate item 10 passes (or an alternative is chosen and recorded).
2. The oracle equivalence suite (§13.1) passes in CI and the nightly run, after every maintenance operation and crash-matrix case (§13.3).
3. Bloom golden vectors and no-false-negative properties pass (§13.2).
4. Performance targets in §13.8 are met on the reference corpus.
5. `joy-connect storage verify` is clean after the full test matrix; `rescan` reproduces identical catalog rows from files alone (tested).
6. All imports outside `internal/msglog` avoid the Parquet library; the dependency budget (SPEC §2.2) holds.
