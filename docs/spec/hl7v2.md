# Package spec: `internal/datatype/hl7v2`

Parent: `SPEC.md` §3.6 (auto-extracted metadata), §4.1 (HL7 v2.x), §5.3 (Lua `msg` API), §8.4 (`message_type` envelope column).

### Default auto-extracted metadata (`ExtractDefaultMetadata(doc)`)

When `storage.auto_metadata = true` (default for Flows with an `hl7v2` input connector), the engine populates these typed, Bloom-indexed metadata columns automatically after parsing (before user filters/transformers run; scripts may override via `ctx.metadata:set(...)`):

| Column | Type | HL7 v2 path (first non-empty) | Indexed | Sensitive |
|---|---|---|---|---|
| `patient_id` | `string` | `PID.3.1`, fallback `PID.2.1` | `true` | `true` |
| `visit_id` | `string` | `PV1.19.1`, fallback `PID.18.1` | `true` | `true` |
| `placer_order_number` | `string` | `ORC.2.1`, fallback `OBR.2.1` | `true` | `false` |
| `filler_order_number` | `string` | `ORC.3.1`, fallback `OBR.3.1` | `true` | `false` |
| `accession_number` | `string` | `OBR.18`, fallback `OBR.3.1`, `IPC.1.1` | `true` | `false` |
| `message_control_id` | `string` | `MSH.10` | `true` | `false` |
| `sending_application` | `string` | `MSH.3.1` | `true` | `false` |
| `sending_facility` | `string` | `MSH.4.1` | `true` | `false` |
| `receiving_application` | `string` | `MSH.5.1` | `true` | `false` |
| `receiving_facility` | `string` | `MSH.6.1` | `true` | `false` |

Absent or empty fields leave the column `NULL`. `message_type` (`MSH.9`) is already stored in the fixed envelope column.
Status: Draft v0.1. This file is the **behavioural contract**; code is generated from it, and the tests in §13 are the acceptance criteria.

---

## 1. Scope

In scope: a lenient, **lossless**, dependency-free (stdlib only) HL7 v2.x parser, mutator, serializer and ACK builder, plus path access (`get/set/delete/count/each`), escape handling, and timestamp helpers.

Out of scope: schema/profile validation, segment grouping (no `ADT_A01` structure model), vocabulary tables, MLLP framing (see `mllp.md`), character-set transcoding (done by the connector before parsing; see §4.1).

Design principles:

1. **Lossless round-trip.** `Serialize(Parse(b)) == b` for every accepted input (modulo the explicit terminator normalization in §8). Unmodified parts of a modified message are re-emitted byte-for-byte.
2. **Lenient in, strict out.** Real-world feeds are messy; the parser accepts and reports warnings. Mutators always produce well-formed output.
3. **No hard-coded delimiters.** Everything is derived from `MSH`.
4. **Never panic**, never allocate unboundedly; every limit in §11 is enforced.

---

## 2. Definitions

| Term | Meaning |
|---|---|
| Segment | A line starting with a 3-char name `[A-Z][A-Z0-9]{2}` |
| Field | Separated by the field separator (default `\|`) |
| Repetition | Separated by the repetition separator (default `~`) within a field |
| Component | Separated by the component separator (default `^`) within a repetition |
| Subcomponent | Separated by the subcomponent separator (default `&`) within a component |
| Escape char | Default `\`; introduces escape sequences (§7) |
| Truncation char | Optional 5th encoding character (`#`, HL7 2.7+) |
| Empty | Field present, zero length (`\|\|`) |
| Absent | Field index beyond the number of fields in the segment, or segment not present |
| Null | The literal two-character value `""` (explicit "delete/no value") |

---

## 3. Wire format

```
MSH|^~\&|SENDAPP|SENDFAC|RECVAPP|RECVFAC|20240102030405||ADT^A01^ADT_A01|MSG00001|P|2.5.1\r
EVN|A01|20240102030405\r
PID|1||12345^^^HOSP^MR~99999^^^NATL^NI||Doe^John^Q||19800229|M|||1 Main St^^Antwerp^^2000^BE||+32 3 555 0100\r
```

- Message = one or more segments; first segment is `MSH`.
- Segment terminator on the wire: `\r` (0x0D). Accepted on input: `\r`, `\n`, `\r\n` (and mixtures).
- `MSH-1` is the field separator itself (the byte right after `MSH`); `MSH-2` is the encoding-characters string (4 or 5 chars): component, repetition, escape, subcomponent[, truncation].
- Delimiters must be 4 (or 5) **distinct**, printable, non-alphanumeric ASCII bytes other than `\r` `\n`.

---

## 4. Parsing rules

### 4.1 Input normalization

Input is `[]byte`, assumed to be already decoded to UTF-8 (or a single-byte charset treated byte-transparently). The parser does **not** require valid UTF-8 and never alters bytes it does not need to interpret; delimiters are single bytes, so this is safe for UTF-8, ISO-8859-x and windows-125x.

Before parsing:

1. Strip a leading UTF-8 BOM (`EF BB BF`) → warning `W_BOM`.
2. Skip leading ASCII whitespace and control bytes (including stray MLLP residue `0x0B`, `0x1C`) before the first `MSH` → warning `W_LEADING_GARBAGE` with count. If no `MSH` is found within the first 1 KiB → `ErrNoMSH`.
3. Trailing bytes after the last segment terminator that are only whitespace/control are dropped (warning `W_TRAILING_GARBAGE`); other trailing bytes form a final unterminated segment (warning `W_NO_FINAL_TERMINATOR`).

### 4.2 Segment splitting

Split on `\r\n`, `\r` or `\n`. Empty lines between segments are dropped (warning `W_EMPTY_SEGMENT`, count). A line whose first three bytes are not a valid segment name:

- **Lenient mode (default):** treated as a continuation of the previous segment's last field (some senders embed raw line breaks inside free text such as `NTE-3`); the line break is stored as a literal `\n` escape in the raw text → warning `W_BAD_SEGMENT_NAME`. If there is no previous segment → `ErrBadSegment`.
- **Strict mode:** `ErrBadSegment` with line number.

Segment names are case-sensitive; lowercase names are invalid.

A segment line may be exactly the name (`ZXX`) with no fields; that is a valid segment with zero fields.

### 4.3 MSH handling

- Byte 3 of the first line is the field separator `F` (must satisfy §3 distinctness once the encoding chars are known).
- Encoding chars = bytes after `F` up to the next `F`. Length 4 or 5, else `ErrBadEncodingChars` (lenient mode repairs a 3-char string by appending the default subcomponent `&`, warning `W_SHORT_ENCODING_CHARS`).
- Field numbering for `MSH` is shifted: `MSH.1` = `F`, `MSH.2` = encoding chars, `MSH.3` = first field after the encoding chars. This matches the HL7 specification (and Mirth).
- Delimiters apply to the **whole message**; later `MSH` segments in the same payload (batch files) are parsed with their own delimiters only in batch mode (§4.7).

### 4.4 Field/level parsing

Parsing is **lazy**: the message stores each segment as raw bytes after splitting; field/repetition/component/subcomponent structure is computed on first access and cached. Modification marks the affected segment dirty; clean segments serialize from their original raw bytes.

Structure is exactly the delimiter tree. Trailing empty components/repetitions/fields are **preserved** (`a^b^^` has 4 components; `X|1||` has 3 fields).

### 4.5 Empty, absent, null

| Input | `Get` result `(value, found)` | `IsNull` | Notes |
|---|---|---|---|
| `PID\|1\|\|` field 2 | `("", true)` | false | empty |
| `PID\|1` field 5 | `("", false)` | false | absent (beyond segment) |
| `PID\|1\|""` field 2 | `("", true)` | **true** | explicit null; `GetRaw` returns `""` (two quote chars) |
| `PID.5.2` on field `Doe` | `("", false)` | false | component absent |
| `PID.5.1` on field `Doe` | `("Doe", true)` | false | implicit first component (§6.3) |

`found == false` for segments/fields/components that do not exist; empty-but-present is `found == true`.

### 4.6 Lenient/strict and warnings

`ParseOptions{Strict bool, MaxSize, MaxSegments, AllowBatch bool}`. Warnings are collected in `Message.Warnings []Warning{Code, Line, Detail}` (capped at 100). Warnings never change the output of `Serialize`.

### 4.7 Batch input (optional, file connector)

`ParseBatch(b []byte) ([]*Message, error)` splits input containing `FHS/BHS/…/BTS/FTS` wrappers or multiple `MSH` segments into messages: a new message starts at every `MSH` line; `FHS`, `BHS`, `BTS`, `FTS` lines are discarded (their text is available via `BatchInfo`). Each message uses its own `MSH` delimiters. Used by the file source `split_hl7_by_msh` option.

---

## 5. Data model and Go API

```go
package hl7v2

type Delimiters struct {
    Field, Component, Repetition, Escape, SubComponent byte
    Truncation byte // 0 if absent
}

type Message struct {
    Delims   Delimiters
    Warnings []Warning
    // unexported: []*segment (raw bytes + lazily parsed fields + dirty flag)
}

type ParseOptions struct {
    Strict      bool
    MaxSize     int // default 16 MiB
    MaxSegments int // default 100_000
}

func Parse(b []byte, opt ParseOptions) (*Message, error)
func ParseBatch(b []byte, opt ParseOptions) ([]*Message, error)
func New(d Delimiters) *Message              // empty message with MSH skeleton (fields 1-2 set)
func (m *Message) Clone() *Message

// Reads
func (m *Message) Get(path string) (string, bool)        // decoded per §6.3
func (m *Message) GetRaw(path string) (string, bool)     // no unescape, includes sub-delimiters
func (m *Message) GetAll(path string) []string           // path may contain [*]
func (m *Message) Exists(path string) bool
func (m *Message) IsNull(path string) bool
func (m *Message) Count(path string) int                 // segments (SEG) or repetitions (SEG.F)
func (m *Message) Each(path string) iter.Seq[*Node]      // matches in document order

// Writes (all return error on invalid path or limit violation)
func (m *Message) Set(path, value string) error          // value is plain text; delimiters are escaped
func (m *Message) SetRaw(path, value string) error       // value may contain delimiters; structure-defining
func (m *Message) SetNull(path string) error             // writes ""
func (m *Message) Delete(path string) error              // §6.5
func (m *Message) AddSegment(raw string, after string) error   // after: "" = append; "PID" or "OBX[2]" = after that segment
func (m *Message) RemoveSegment(name string, index int) error  // index 1-based; 0 = all of that name

func (m *Message) Serialize() []byte                     // §8
func (m *Message) String() string

type Node struct{ /* handle to a matched segment/field/component for Each */ }
func (n *Node) Get(rel string) (string, bool)            // path relative to the node, e.g. "5.1"
func (n *Node) Path() string

type Info struct {
    MessageType, TriggerEvent, Structure string // MSH-9.1, 9.2, 9.3
    ControlID, Version, ProcessingID     string // MSH-10, 12, 11
    SendingApp, SendingFacility          string // MSH-3.1, 4.1
    ReceivingApp, ReceivingFacility      string // MSH-5.1, 6.1
    Charset                              string // MSH-18 (first repetition)
    Timestamp                            string // MSH-7
}
func (m *Message) Info() Info
```

`Message` is **not safe for concurrent mutation**; concurrent read-only use is safe after `Parse` returns provided no lazy-parse caches are written without synchronization (implementation: guard lazy parse with `sync.Once` per segment, or fully parse on `Clone`). The engine gives each pipeline invocation its own `Clone`.

The `datatype.Document` adapter (SPEC §4) maps `Get→Get`, `Set→Set`, `Delete→Delete`, `Serialize→Serialize`; HL7-only extras are exposed to Lua as `set_raw`, `set_null`, `is_null`, `add_segment`, `remove_segment`, `get_raw`, `ack`.

> **Amendment to SPEC §5.3:** add `msg:set_raw(path, value)`, `msg:set_null(path)` and `msg:is_null(path)` to the HL7-specific extras.

---

## 6. Path language

### 6.1 Grammar

```
path     = seg [ "." field [ "." comp [ "." sub ] ] ]
seg      = NAME [ "[" idx "]" ]          ; NAME = [A-Z][A-Z0-9]{2}
field    = INT  [ "[" idx "]" ]          ; INT >= 1; the [idx] selects the repetition
comp     = INT                           ; >= 1
sub      = INT                           ; >= 1
idx      = INT | "*"                     ; 1-based; "*" = all
```

No whitespace allowed. `INT` has at most 5 digits. Examples: `MSH.9.1`, `PID.3[2].1`, `OBX[3].5.1`, `NK1[*].2.1`, `PID.3[*]`, `PID`.

### 6.2 Resolution

- Omitted segment index = `[1]`; omitted repetition index = `[1]`.
- `[*]` expands to all matches in **document order** (segments first, then repetitions). `Get` with any `*` returns the first match; use `GetAll`/`Each`.
- Segment occurrence `n` counts segments **of that name**, from the top of the message (not within a group).
- `MSH.1`, `MSH.2` are the delimiters and are read-only (`Set/Delete` → `ErrReadOnlyPath`); `MSH.3+` as in §4.3.
- A path ending at the segment level (`PID`) addresses the whole segment. `Get("PID")` returns the full segment text (raw, without terminator).

### 6.3 Value semantics of `Get`

1. **Implicit first component.** If a field/component has no deeper delimiters, then `.1` addresses the whole value and `.2`+ are absent (HL7 rule). `Get("PID.5.1")` on `Doe` = `Doe`; on `Doe^John` = `Doe`.
2. **Leaf vs composite.** If the addressed node contains no deeper delimiters, `Get` returns the **unescaped** text. If it contains deeper delimiters (e.g. `Get("PID.5")` on `Doe^John&Jr`), `Get` returns the **raw** text including delimiters and escape sequences unchanged, because decoding would lose structure. `GetRaw` always returns raw text.
3. `Get` on a field with repetitions and no `[idx]` returns repetition 1 only. `Get("PID.3[*]")` → first; `GetAll("PID.3[*]")` → all repetitions.
4. `Get` of a null value returns `("", true)`; `GetRaw` returns `""` (two quote bytes).

### 6.4 `Set` semantics

- `Set(path, v)`: `v` is plain text; the delimiter bytes, escape char and `\r`/`\n` in `v` are **escaped** (§7) so the structure is unchanged.
- `SetRaw(path, v)`: `v` is inserted verbatim and **defines structure**. `SetRaw("PID.5", "Doe^John")` sets repetition 1 of field 5 to two components. `SetRaw("PID.3[*]", "A~B")` replaces the whole field including repetitions. `SetRaw` rejects `\r`/`\n` (`ErrInvalidValue`).
- `Set/SetRaw` at a deeper level than currently exists **pads** with empty nodes: from `PID|1` → `Set("PID.5.2","John")` → `PID|1||||^John`; `Set("PID.3[2].1","X")` on a field with one repetition → `…A~X`.
- Setting `MSH.3+` is allowed; `MSH.1/2` is not.
- Setting a segment that does not exist → `ErrSegmentNotFound` (use `AddSegment`). `SEG[n]` with `n` greater than the count → `ErrSegmentNotFound` (never silently creates).
- `SetNull` writes `""` at the addressed node.
- `Set` of an empty string writes an empty value (not null).

### 6.5 `Delete` semantics

| Path level | Effect |
|---|---|
| segment (`OBX[2]`, `OBX[*]`) | Segment removed |
| field (`PID.3[*]`) | Whole field emptied; the separator is kept (field count unchanged) |
| field repetition (`PID.3[2]`) | Repetition removed together with its `~` |
| component / subcomponent | Emptied; delimiters kept |

Deleting a node that does not exist is a no-op (no error).

### 6.6 `Count`

`Count("OBX")` = number of `OBX` segments; `Count("PID.3")` = number of repetitions in `PID-3` of the first `PID` (0 if absent or empty-and-absent; an empty present field counts 0 repetitions, a field `~` counts 2).

---

## 7. Escape sequences

Escape char = `E` (default `\`). Let `F,C,R,T` be field, component, repetition and subcomponent delimiters.

| Sequence | Meaning | Decode to | Encode from |
|---|---|---|---|
| `\F\` | field separator | byte `F` | byte `F` |
| `\S\` | component separator | byte `C` | byte `C` |
| `\R\` | repetition separator | byte `R` | byte `R` |
| `\T\` | subcomponent separator | byte `T` | byte `T` |
| `\E\` | escape char | byte `E` | byte `E` |
| `\.br\` | line break | `\n` (0x0A) | `\n` |
| `\Xhh…\` | hex bytes (even number of hex digits) | the bytes | `\r` → `\X0D\`; other control bytes < 0x20 → `\Xhh\` |
| `\H\` `\N\` `\Mxxxxxx\` `\Zxxx…\` `\Cxxyy\` `\.sp\` `\.fi\` `\.nf\` `\.in…\` `\.ti…\` `\.sk…\` `\.ce\` | formatting / charset / locally defined | **left unchanged** (not decoded) | not produced |

Decode rules:

- Decoding runs only on **leaf** text (§6.3). Sequences are recognized left-to-right, non-overlapping.
- A lone escape char with no closing escape char before the end of the leaf, or an unknown sequence → left **literal** (warning `W_BAD_ESCAPE` once per message). Never an error.
- `\Xhh…\` with an odd number of hex digits or non-hex digits → left literal.
- If the truncation char is present in `MSH-2`, it is **not** decoded or encoded (it is a display hint).

Encode rules (`Set`): process the value byte-by-byte; replace `E`→`\E\`, `F`→`\F\`, `C`→`\S\`, `R`→`\R\`, `T`→`\T\`, `\n`→`\.br\`, `\r`→`\X0D\`. Round-trip: for any `v`, after `Set(p, v)`, `Get(p)` must return `v` (when `p` addresses a leaf).

Custom delimiters (e.g. `|#$*!` style sets) use the actual configured bytes in all of the above; sequence **letters** (`F S R T E`) are fixed.

---

## 8. Serialization

- `Serialize()` joins segments with the output terminator (default `\r`; configurable `\r\n` or `\n` via `SerializeOptions`, default taken from the flow setting) and **ends with a terminator** unless `NoTrailingTerminator` is set.
- Clean segments are emitted from their original raw bytes; dirty segments are rebuilt from the field tree (fields joined by `F`, repetitions by `R`, etc.). No trimming of trailing delimiters.
- If the input used a different terminator and no mutation happened, `Serialize()` with default options returns the **terminator-normalized** form (`\r`). The lossless guarantee in §1 applies when `SerializeOptions.PreserveTerminators` is set (the original terminator per segment is remembered); the engine uses this for the `RAW` content stage.
- `MSH-2` is emitted as stored (including a truncation char if present).
- The result of `Serialize` always parses back with zero errors (property, §13).

---

## 9. ACK builder

```go
type AckMode int
const ( AckOriginal AckMode = iota; AckEnhanced )

type AckCode string // "AA","AE","AR" (original) / "CA","CE","CR" (enhanced)

type AckOptions struct {
    Mode      AckMode
    Code      AckCode
    Text      string            // MSA-3 (escaped); ignored for AA/CA unless non-empty
    Error     *AckError         // optional ERR segment content
    SendingApp, SendingFacility string // override MSH-3/4 (default: original MSH-5/6)
    ControlID func() string     // default: "ACK" + 16 hex random chars; must differ from original MSH-10
    Now       func() time.Time  // default: time.Now; formatted YYYYMMDDHHMMSS (+ZZZZ if Zone set)
    Zone      *time.Location
}

type AckError struct { Code, CodeText, Severity, Segment string; SegmentSeq, FieldPos int; Detail string }

func BuildACK(orig *Message, opt AckOptions) (*Message, error)
func BuildFallbackNAK(raw []byte, cause error, opt AckOptions) *Message // when orig cannot be parsed
```

Rules for `BuildACK`:

1. Delimiters = those of `orig`.
2. `MSH-3/4` = `opt.SendingApp/Facility`, else original `MSH-5/6` (swap); `MSH-5/6` = original `MSH-3/4`.
3. `MSH-7` = now.
4. `MSH-9` = `ACK^<orig MSH-9.2>^ACK` when version ≥ 2.4, else `ACK^<orig MSH-9.2>`; `ACK` alone if the trigger is empty.
5. `MSH-10` = `ControlID()`; never equal to the original `MSH-10`.
6. `MSH-11` = original `MSH-11` (default `P`); `MSH-12` = original `MSH-12` (default `2.5.1`); `MSH-18` copied if present.
7. `MSA-1` = code; `MSA-2` = original `MSH-10` copied **raw** (so escapes round-trip); `MSA-3` = `Text` escaped (omitted for `AA`/`CA` when empty).
8. If `Error != nil` (or the code is `AE/AR/CE/CR` with `Text`), append `ERR`: version ≥ 2.5 → `ERR||<seg>^<seq>^<field>|<code>^<text>^HL70357|<severity>|||<detail>`; version < 2.5 → `ERR|<detail or text>`.
9. Mode validity: `AA/AE/AR` with `AckOriginal`; `CA/CE/CR` with `AckEnhanced`; otherwise `ErrInvalidAckCode`.
10. Auto mode: the MLLP connector may choose `AckEnhanced` when the original `MSH-15` or `MSH-16` is non-empty (`AckAuto` handled by the connector, not the builder).

`BuildFallbackNAK`: uses default delimiters, `MSH|^~\&|||||<ts>||ACK|<id>|P|2.5.1`, `MSA|AR||<escaped cause>`; best-effort copies `MSH-10` by scanning `raw` for the first line starting with `MSH` and splitting on its apparent field separator.

---

## 10. Timestamp helpers

HL7 `TS/DTM` format: `YYYY[MM[DD[HH[MM[SS[.S[S[S[S]]]]]]]]][+/-ZZZZ]`.

```go
type Precision int // Year, Month, Day, Hour, Minute, Second, Fraction1..Fraction4
type TS struct { Time time.Time; Precision Precision; HasZone bool }

func ParseTS(s string, defaultZone *time.Location) (TS, error)  // accepts all lengths above; tolerates a leading/trailing space
func (t TS) Format(layout string) string        // Go layout, e.g. "2006-01-02"
func (t TS) String() string                     // HL7 form at original precision
func FormatTS(t time.Time, p Precision, withZone bool) string
```

- No zone in the string → `defaultZone` (engine setting `hl7.default_timezone`, default `UTC`).
- Invalid calendar values (month 13, day 30 in February, …) → error; `20240229` is valid, `20230229` is not.
- Empty string → `ErrEmptyTS` (callers decide).
- Lua: `hl7.datetime(s)` returns an object with `:format(layout)`, `:add(duration)`, `:unix()`; invalid input returns `nil, err`.

---

## 11. Limits and errors

| Limit | Default | Error |
|---|---|---|
| Message size | 16 MiB | `ErrTooLarge` |
| Segments per message | 100,000 | `ErrTooManySegments` |
| Single segment length | 4 MiB | `ErrSegmentTooLong` |
| Fields per segment | 10,000 | `ErrTooManyFields` |
| Path length | 256 B | `ErrBadPath` |
| Warnings stored | 100 | (silently capped) |

Errors are typed (`errors.Is`): `ErrNoMSH`, `ErrBadEncodingChars`, `ErrBadSegment`, `ErrBadPath`, `ErrSegmentNotFound`, `ErrReadOnlyPath`, `ErrInvalidValue`, `ErrInvalidAckCode`, `ErrTooLarge`, … Each parse error carries the 1-based line number and byte offset.

Warning codes: `W_BOM`, `W_LEADING_GARBAGE`, `W_TRAILING_GARBAGE`, `W_NO_FINAL_TERMINATOR`, `W_EMPTY_SEGMENT`, `W_BAD_SEGMENT_NAME`, `W_SHORT_ENCODING_CHARS`, `W_BAD_ESCAPE`, `W_MIXED_TERMINATORS`.

---

## 12. Concurrency and performance

- Parse is O(n), single pass for segment splitting; field parsing is lazy.
- Targets (reference machine, SPEC §14): parse + `Info()` of a 1.5 KB ADT ≤ 10 µs and ≤ 10 allocations; parse + 20 `Get` calls ≤ 25 µs; `Set` on a clean segment ≤ 2 µs; `Serialize` of an unmodified message performs a single allocation.
- No global mutable state; `ControlID` default uses `crypto/rand`.

---

## 13. Test requirements

### 13.1 Golden vectors (must be implemented verbatim)

Message **A** (terminator `\r`, shown with line breaks):

```
MSH|^~\&|SENDAPP|SENDFAC|RECVAPP|RECVFAC|20240102030405||ADT^A01^ADT_A01|MSG00001|P|2.5.1
EVN|A01|20240102030405
PID|1||12345^^^HOSP^MR~99999^^^NATL^NI||Doe^John^Q||19800229|M|||1 Main St^^Antwerp^^2000^BE||+32 3 555 0100
PV1|1|I|WARD1^101^A
```

| Call | Expected |
|---|---|
| `Get("MSH.1")` | `"|"` |
| `Get("MSH.2")` | `` `^~\&` `` |
| `Get("MSH.3")` | `"SENDAPP"` |
| `Get("MSH.9")` | `"ADT^A01^ADT_A01"` (composite → raw) |
| `Get("MSH.9.2")` | `"A01"` |
| `Get("MSH.10")` / `Get("MSH.12")` | `"MSG00001"` / `"2.5.1"` |
| `Get("PID.2")` | `("", true)` (empty) |
| `Get("PID.3")` | `"12345^^^HOSP^MR"` (repetition 1, raw) |
| `Get("PID.3[2].1")` / `Get("PID.3[2].4")` | `"99999"` / `"NATL"` |
| `Count("PID.3")` | `2` |
| `Get("PID.5.2")` | `"John"` |
| `Get("PID.7")` | `"19800229"` |
| `Get("PID.11.3")` | `"Antwerp"` |
| `Get("PID.13")` | `"+32 3 555 0100"` |
| `Get("PID.40")` | `("", false)` |
| `Get("OBX")` | `("", false)`; `Count("OBX") == 0` |
| `Info()` | `MessageType=ADT, Trigger=A01, Structure=ADT_A01, ControlID=MSG00001, Version=2.5.1, ProcessingID=P, SendingApp=SENDAPP` |

Mutation vectors:

| Start | Operation | Result (`\r` shown as ↵) |
|---|---|---|
| `PID\|1↵` | `Set("PID.5.2","John")` | `PID\|1\|\|\|\|^John↵` |
| `PID\|1\|\|A↵` | `Set("PID.3[2]","X")` | `PID\|1\|\|A~X↵` |
| `NTE\|1↵` | `Set("NTE.3","a\|b^c")` | `NTE\|1\|\|a\F\b\S\c↵` |
| `NTE\|1\|\|a\F\b\S\c↵` | `Get("NTE.3")` | `"a\|b^c"` |
| `NTE\|1↵` | `Set("NTE.3","l1\nl2")` | `NTE\|1\|\|l1\.br\l2↵` |
| `PID\|1\|\|""↵` | `Get("PID.3")` / `IsNull("PID.3")` | `("", true)` / `true` |
| `PID\|1\|\|""↵` | `Serialize()` | unchanged |
| message A | `Delete("PID.3[2]")` | `PID.3` becomes `12345^^^HOSP^MR` |
| message A | `Delete("PID.3[*]")` | `PID\|1\|\|\|\|Doe^John^Q…` (field emptied, field count unchanged) |
| message A | `RemoveSegment("EVN",1)` | `EVN` line gone, others byte-identical |
| message A | `Set("MSH.1","#")` | `ErrReadOnlyPath` |
| message A | `Set("PID[2].5","X")` | `ErrSegmentNotFound` |

Escape vectors (default delimiters): `O\S\Brien` → `Get` gives `O^Brien`; `a\X4142\b` → `aABb`; `a\Q\b` → literal `a\Q\b` + `W_BAD_ESCAPE`; `trailing\` → literal + warning; `\.br\` → `\n`; `\H\bold\N\` → unchanged.

Custom delimiters: `MSH#$*!\#...` with `F='#'`, `C='$'`, `R='*'`, `E='!'`, `T='\'` must satisfy all semantics above with those bytes.

ACK vector (message A, `AckOriginal`, `AA`, fixed clock `20240102030406`, `ControlID` → `ACK0000000000000001`):

```
MSH|^~\&|RECVAPP|RECVFAC|SENDAPP|SENDFAC|20240102030406||ACK^A01^ACK|ACK0000000000000001|P|2.5.1
MSA|AA|MSG00001
```

and for `AE` with text `bad thing`: `MSA|AE|MSG00001|bad thing` followed by an `ERR` segment per §9 rule 8.

TS vectors: `2024` (Year), `202401` , `20240102`, `2024010203`, `202401020304`, `20240102030405`, `20240102030405.1234`, `20240102030405+0100`, `20230229` → error, `2024022` → error.

Leniency vectors: BOM + message; `\n`-terminated; `\r\n`-terminated; mixed terminators (`W_MIXED_TERMINATORS`); missing final terminator; empty lines; a segment with an embedded raw line break (`NTE|1||line1⏎line2` → one `NTE`, text stored with `\.br\`-equivalent, `W_BAD_SEGMENT_NAME`); `MSH` with 3-char encoding chars (repaired).

### 13.2 Property tests (`testing/quick` or hand-rolled generators)

1. **Round-trip:** for any generated message and any accepted mutation sequence, `Parse(Serialize(m))` succeeds with no errors and `Get` over all valid paths returns identical results.
2. **Lossless:** `Serialize(Parse(b))` equals `b` with `PreserveTerminators`, for every `b` the parser accepts.
3. **Set/Get inverse:** for random strings `v` (including delimiters, escape chars, `\r`, `\n`, NUL, non-ASCII), `Get` after `Set` returns `v` at leaf paths.
4. **Delimiter independence:** the same logical message rendered with random valid delimiter sets yields equal `Get` results.
5. **Count/Each/GetAll consistency** for `[*]` paths.
6. **No panic, bounded memory** on arbitrary bytes (see fuzz).

### 13.3 Fuzzing

`FuzzParse`, `FuzzPath`, `FuzzSetGet`, `FuzzACK` (`go test -fuzz`); seed corpus = all golden vectors + `testdata/hl7/*.hl7` (synthetic, **no real PHI**). Invariants: never panics; if `Parse` succeeds then `Serialize` output re-parses without error; memory/time limits hold.

### 13.4 Corpus

`testdata/hl7/` must contain synthetic ADT (A01/A03/A04/A08), ORU^R01, ORM^O01, MDM^T02, SIU^S12, ACK, and malformed samples across versions 2.3–2.8, plus at least one message each with: repeating fields, long NTE text with escapes, `ZXX` segments, non-ASCII (UTF-8 and ISO-8859-1), batch wrapper.

### 13.5 Benchmarks

`BenchmarkParseADT`, `BenchmarkGet20`, `BenchmarkSetSerialize`, `BenchmarkACK` with allocation reporting; CI fails on > 25 % regression versus the stored baseline.

---

## 14. Acceptance criteria

The package is done when:

1. All vectors in §13.1 pass exactly as specified.
2. Property tests and a 10-minute fuzz run per target pass in CI.
3. Benchmarks meet §12 targets.
4. `go vet`, `staticcheck`, race detector (`-race`) clean; coverage ≥ 90 % statements.
5. The package imports only the standard library.
6. The Lua `msg` adapter (SPEC §5.3) passes the same vectors through the script layer.
