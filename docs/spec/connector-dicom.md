# Package spec: `internal/datatype/dicom`, `internal/dicom`, `internal/connector/dicom`

Parent: `SPEC.md` §4 (data types), §7 (connectors), `attachments.md` (blob store for bulk data), `connector-webservice.md` (DICOMweb transport), `luastd.md` §2/§9 (profiles, Lua), `mllp.md` §6 (TLS), `engine.md`, `script.md`.
Dependencies: **none beyond the stdlib** for the core (in-repo Upper Layer, DIMSE, dataset codec, dictionary tables). Optional build tag `dicom_charsets` adds `golang.org/x/text` for multi-byte/ISO 2022 character sets.
Status: Draft v0.1. Behavioural contract; tests in §14 and the spike decisions in §15 are the acceptance criteria.

---

## 1. Scope

| Component | Role | Phase |
|---|---|---|
| `dicom` data type | DICOM objects as **DICOM JSON (PS3.18 F) with blob-referenced bulk data**; Part 10 / network encodings in and out | 1 |
| `dicom-scp` (source) | Storage SCP (C-STORE receive) + Verification SCP (C-ECHO); optional Worklist provider | 1 (worklist 2) |
| `dicom-sender` (destination) | Storage SCU (C-STORE send) | 1 |
| `dicom-op` (destination) and Lua `dicom.client` | C-ECHO, C-FIND, **C-MOVE**, C-GET, MWL C-FIND (SCU) | 1 |
| Worklist provider (MWL SCP) + `dicom-worklist` destination | serve modality worklists fed by HL7/FHIR orders | 2 |
| DICOMweb: STOW-RS/QIDO-RS/WADO-RS client + STOW-RS listener | HTTP based | 2 |
| De-identification (`dicom.deidentify`) | PS3.15 basic profile subset | 2 |

Non-goals (v1): a PACS/archive (no Query/Retrieve **SCP**, no image storage service beyond the blob store), image rendering/decoding/transcoding of compressed pixel data, N-services (storage commitment, MPPS, print), SOP-class-specific semantics (SR content trees, RT, waveform), DICOM Kerberos/SAML identity, asynchronous operations windows > 1, PDU-level multiplexing of several DIMSE operations.

---

## 2. `dicom` data type

### 2.1 Canonical in-message form

A message's content for the `dicom` data type is **DICOM JSON** (PS3.18 Annex F.2): an object keyed by 8-hex-digit tags, each `{"vr": "...", "Value": [...]}` / `"InlineBinary"` / `"BulkDataURI"`.

- **Group 0002** (file meta) elements appear as ordinary members; `(0002,0010) TransferSyntaxUID` is **required** (it defines how bulk data bytes are encoded).
- **Bulk data**: PixelData `(7FE0,0008|0009|0010)` and any OB/OD/OF/OL/OW/UN value whose length exceeds `inline_limit` (default 64 KiB) are stored in the blob store; the JSON carries `"BulkDataURI": "joy-connect-blob:sha256/<hex>?size=…"` (`attachments.md` §2). Smaller binary values use `InlineBinary` (base64).
- **Blob content = the value field bytes exactly as encoded in the dataset's transfer syntax** (native: the raw value bytes; encapsulated: the complete item stream — Basic Offset Table item, fragment items, and sequence delimitation item). Therefore re-sending in the **same transfer syntax** needs no transformation, and compressed pixel data is carried verbatim.
- Strings are UTF-8 in JSON (decoded per `SpecificCharacterSet`, §2.5); `SpecificCharacterSet` stays in the JSON (set to `ISO_IR 192` when strings were re-encoded, see §2.5).
- Numbers per PS3.18 (IS/DS as JSON numbers when representable exactly, else strings — `DS` text with more than 15 significant digits stays a **string**; Documents preserve original text).
- Content stages (RAW etc.) store this JSON; it is searchable text and PHI (access rules per `SPEC.md` §11).

### 2.2 Document API (uniform with other types, plus DICOM extras)

Paths (read and write): tag forms `(0010,0010)`, `00100010`; keywords `PatientName`; sequences `ScheduledProcedureStepSequence[1].Modality`, `(0040,0100)[1].(0008,0060)`; private tags `(0029,"CREATOR NAME",10)` (creator resolved to the private block of the dataset; created if absent on `Set`); wildcards `[*]`.

| Method | Behaviour |
|---|---|
| `msg:get(path)` | string-valued VRs: values joined with `\` when VM > 1; numeric VRs: decimal text; PN: first group as `Family^Given^Middle^Prefix^Suffix`; AT: `(gggg,eeee)`; binary VRs: `nil` (use `get_bulk`); sequences: `nil` (iterate `each`) |
| `msg:get_all(path)` | array of values (one per VM item; PN as strings of the first group) |
| `msg:get_pn(path)` | `{alphabetic={family=,given=,middle=,prefix=,suffix=}, ideographic=…, phonetic=…}` |
| `msg:vr(path)` | VR string or `nil` |
| `msg:set(path, value[, {vr=}])` | validates value against the VR (§2.3); unknown/private tags need `{vr=}`; table value = multiple values (VM); `nil` = empty value (zero length) |
| `msg:delete(path)` | removes the element (`msg:clear(path)` sets it empty) |
| `msg:exists/count/each/clone/to_string/type` | as the uniform API; `to_string` = DICOM JSON |
| `msg:get_bulk(path)` | blob ref string (or `nil`) ; `msg:set_bulk(path, ref_or_bytes[, {vr=}])` |
| `msg:transfer_syntax()` / `msg:sop_class()` / `msg:sop_instance()` | convenience |
| `msg:remove_private([{keep_creators={…}}])` | removes private elements/blocks |

### 2.3 VR validation (on `Set`, `strict=true` default; `lenient` per flow)

Per PS3.5 Table 6.2-1: `AE` ≤ 16 chars (no backslash/control), `AS` `nnnD|W|M|Y`, `CS` ≤ 16 chars `[A-Z0-9 _]`, `DA` `YYYYMMDD` valid calendar date (empty allowed), `DS` ≤ 16 chars decimal text, `DT` `YYYY[MM[DD[HH[MM[SS[.F{1,6}]]]]]][±ZZZZ]`, `IS` ≤ 12 chars integer, `LO` ≤ 64 chars, `LT` ≤ 10,240, `PN` ≤ 64 chars per component group (5 components, `=`-separated groups), `SH` ≤ 16, `ST` ≤ 1,024, `TM` `HH[MM[SS[.F{1,6}]]]`, `UC` unlimited, `UI` ≤ 64 chars `[0-9.]`, each component without leading zeros (except `0`), `UR`, `UT`, `UL/US/SL/SS` ranges, `FL/FD` finite or NaN/Inf allowed, `OB/OW/OD/OF/OL/OV/UN` bytes. Backslash splits values for string VRs except `LT/ST/UT/UR/UC`(UC splits). Violations → `ErrVRValue` (strict) or truncation/pass-through with a warning (lenient). **Parsing** received data is always lenient (it reports warnings but ingests; see §4.8).

### 2.4 Encodings

| Direction | Support |
|---|---|
| Part 10 file (preamble + `DICM` + group 0002) ↔ Document | read/write; `dicom.to_part10(doc)` recomputes `(0002,0000)` group length, `MediaStorageSOPClassUID/InstanceUID` from the dataset, `ImplementationClassUID` (engine's `2.25.`-based UID), `ImplementationVersionName` (`JOY_CONNECT_<ver>`) |
| Network dataset (no file meta) ↔ Document | transfer syntax from the negotiated presentation context |
| Transfer syntaxes read | Implicit VR LE `1.2.840.10008.1.2`, Explicit VR LE `.1.2.1`, Deflated Explicit VR LE `.1.2.1.99`, Explicit VR BE `.1.2.2` (retired, **read-only**), **all encapsulated** syntaxes (JPEG baseline/extended/lossless, JPEG-LS, JPEG 2000, RLE, MPEG2/4, HEVC, JPIP referenced…) as **opaque pass-through** (pixel data is never decoded) |
| Transfer syntaxes written | Implicit/Explicit VR LE, Deflated Explicit LE; encapsulated syntaxes only as pass-through of the stored item stream; **no BE output, no transcoding** between native and encapsulated or between encapsulated syntaxes in v1 |
| Conversions | native ↔ native (Implicit ↔ Explicit ↔ Deflated LE) supported (blobs are LE value bytes; VR for implicit→explicit from the dictionary, `UN` for unknown private elements, with the PS3.5 rules for implicit-encoded private sequences) |
| DICOM JSON ↔ Document | canonical (this section) |
| Native DICOM XML (PS3.19) | phase 2 (`convert.dicom_to_xml/xml_to_dicom`) |

### 2.5 Character sets

`SpecificCharacterSet (0008,0005)` handling: core build supports `ISO_IR 6` (default repertoire), `ISO_IR 100` (Latin-1), `ISO_IR 192` (UTF-8), and also `ISO_IR 101/109/110/144/127/126/138/148/166/13` single-byte sets via small in-repo tables. Multi-byte and ISO 2022 sets (e.g., `ISO 2022 IR 87`, `GB18030`, `GBK`, `ISO 2022 IR 149`) need `dicom_charsets`. When a dataset declares an unsupported set: `charset_policy` — `reject` (default; `ErrUnsupportedCharset`, DICOM status `C000`-class "cannot understand") or `bytewise` (lossless pass-through: string bytes are mapped 1:1 to U+0000–U+00FF in the JSON; such elements are read-only for scripts; the original `SpecificCharacterSet` is kept so re-serialization restores the exact bytes). On serialization to the network/Part 10 the dataset's declared set is used when all text is representable, otherwise the dataset is written as `ISO_IR 192` and `SpecificCharacterSet` updated (a deliberate, logged normalization). Value-length limits are checked in **characters** after decoding, bytes after encoding (a dataset exceeding a VR's byte limit after UTF-8 encoding is truncated only under `lenient`).

### 2.6 Parser safety (normative)

Sequence/item nesting ≤ 64; elements per dataset ≤ 1,000,000; single value ≤ `max_value_bytes` (default 4 GiB; bulk values streamed to blobs); undefined-length items/sequences parsed iteratively (no recursion beyond the nesting limit); odd value lengths tolerated (warning `W_ODD_LENGTH`, treated as padded); invalid/unknown VR codes in explicit VR → treated as `UN` with warning; implicit-VR `UN` sequences with undefined length parsed per PS3.5 §6.2.2; `(FFFE,E000)` items outside sequences → error; Deflate expansion ratio ≤ 20:1 and absolute `max_deflated_bytes` (default 1 GiB); tags in repeating groups (50xx, 60xx, 7Fxx…) resolved through the dictionary rules; duplicate tags → last wins + warning; out-of-order tags tolerated on read (sorted on write). Parser never panics, never allocates based on an unchecked length (lengths are validated against remaining stream/limits first).

### 2.7 UIDs

`dicom.uid([root])` → UUID-derived UID `2.25.<UUID as decimal integer>` when no root is configured (valid per ITU-T X.667; ≤ 44 chars), or `<root>.<unique suffix>` (≤ 64 chars). Normative vectors: UUID `00000000-0000-0000-0000-000000000001` → `2.25.1`; UUID `ffffffff-ffff-ffff-ffff-ffffffffffff` → `2.25.340282366920938463463374607431768211455`. Engine setting `dicom.uid_root` (organization root) optional.

---

## 3. Connection profile `dicom_ae`

| Property | Default | Notes |
|---|---|---|
| `ae_title` | — | **called** AE title (remote); 1–16 chars, printable ASCII (0x20–0x7E) except `\`, no leading/trailing spaces, not all spaces |
| `host`, `port` | —, `104`/`11112` | |
| `calling_ae` | flow's AE | our title for this peer |
| `tls` | off | TLS 1.2+ per BCP 195 (DICOM Secure Transport Connection Profile): same properties as `mllp.md` §6.2 incl. `ca_ref`, client cert, `server_name`, `pin_sha256`; `insecure_skip_verify` gated |
| `max_pdu` | 65,536 | proposed max PDU length we can receive (4,096–1,048,576) |
| `connect_timeout` | 10 s | TCP (+TLS) |
| `association_timeout` | 30 s | wait for A-ASSOCIATE-AC/RJ (ARTIM) |
| `dimse_timeout` | 60 s | wait for each DIMSE response/PDU progress |
| `release_timeout` | 5 s | wait for A-RELEASE-RP before abort |
| `idle_timeout` | 30 s | close idle reused associations |
| `max_associations` | 2 | concurrent per peer/profile |
| `user_identity` | none | `username` or `username_passcode` (`passcode_ref`); `positive_response_requested: true` |
| `extended_negotiation` | defaults | Query/Retrieve: `relational`, `date_time_matching`, `fuzzy_matching`, `timezone_support`, `enhanced_multiframe` as booleans |
| `preferred_transfer_syntaxes` | `[explicit_le, implicit_le]` | order proposed after the object's own |
| `retry_on_reject` | `transient` | A-ASSOCIATE-RJ result 2 retryable |
| `egress` | as http profile | host allow/deny policy (`connector-webservice.md` §2.3), `deny_private` default **false for dicom_ae** (modalities/PACS are typically internal) but `allowed_cidrs` required |

Local AE configuration (engine settings): `dicom.local_aes: [{title: "JOY_CONNECT_SCP", description}]` — titles available to SCP sources and as `calling_ae`.

---

## 4. Upper Layer and DIMSE engine (`internal/dicom`)

### 4.1 Upper Layer (PS3.8)

PDUs: A-ASSOCIATE-RQ(01)/AC(02)/RJ(03), P-DATA-TF(04), A-RELEASE-RQ(05)/RP(06), A-ABORT(07). Parsing validates lengths before allocation (PDU ≤ negotiated max + 6; item lengths ≤ remaining; presentation contexts ≤ 128, odd IDs 1–255). Implementation Class UID and Version Name items (`JOY_CONNECT_<ver>`) are sent; **Asynchronous Operations Window** is negotiated as 1/1 (a peer's larger request is answered with 1/1); SCP/SCU **Role Selection** supported (needed for C-GET); **User Identity** sub-item supported (username, username+passcode); SOP Class Extended Negotiation supported for Q/R relational/date-time/fuzzy/timezone/enhanced-multiframe flags.

State machine: the standard UL association state machine (Sta1–Sta13) with timers ARTIM; unexpected PDUs → A-ABORT (source 2, reason 2/3/4). TCP read/write deadlines tie to `dimse_timeout`.

### 4.2 Presentation contexts and transfer syntax selection

- **SCU:** for each operation propose one context per abstract syntax (SOP class) with transfer syntaxes in this order: the object's own (for stores), then `preferred_transfer_syntaxes`. For stores of encapsulated objects, **only** the object's own syntax is proposed (no transcoding available). A context rejected by the peer (result 3 abstract syntax not supported / 4 transfer syntaxes not supported) → `no_accepted_context` (non-retryable).
- **SCP:** accepts a proposed context iff the abstract syntax is in `accepted_sop_classes` and at least one proposed transfer syntax is in `accept_transfer_syntaxes` (default: Explicit LE, Implicit LE, Deflated Explicit LE, **and all encapsulated syntaxes** since they are passed through, but **not** Explicit BE unless `accept_big_endian: true`); the selected syntax is the first in **our preference order** that the peer proposed (preference: Explicit LE, Implicit LE, Deflated, then compressed as proposed). Max 128 contexts; excess rejected (result 2 provider-rejection).

### 4.3 DIMSE messages

Command sets are always Implicit VR LE. Supported commands: C-STORE (RQ 0x0001 / RSP 0x8001), C-GET (0x0010/0x8010), C-FIND (0x0020/0x8020), C-MOVE (0x0021/0x8021), C-ECHO (0x0030/0x8030), C-CANCEL-RQ (0x0FFF). N-* services are rejected with the appropriate status/abort. Command elements handled: `(0000,0000)` group length, `0002` Affected SOP Class UID, `0003` Requested SOP Class UID, `0100` Command Field, `0110` Message ID, `0120` Message ID Being Responded To, `0600` Move Destination, `0700` Priority, `0800` Command Data Set Type (`0x0101` = no data set), `0900` Status, `0901` Offending Element, `0902` Error Comment, `1000` Affected SOP Instance UID, `1020–1023` Number of Remaining/Completed/Failed/Warning Sub-operations, `1030` Move Originator AE Title, `1031` Move Originator Message ID. P-DATA-TF fragmentation respects the peer's max PDU; data sets stream (no whole-object buffering).

### 4.4 Status classification

| Status | Class |
|---|---|
| `0000` | Success |
| `FF00`, `FF01` | Pending |
| `FE00` | Cancel |
| `0001`, `Bxxx` (e.g., `B000`, `B006`, `B007`) | Warning |
| `Axxx` (e.g., `A700` refused/out of resources, `A701`/`A702`, `A801` move destination unknown, `A900` data set does not match SOP class), `Cxxx` (cannot understand/unable to process), `01xx`, `02xx` (e.g., `0122` SOP class not supported, `0124` not authorised, `0211` unrecognized operation) | Failure |
| anything else | Failure (logged as unknown) |

Retryability defaults (Failure class): `A700`, `A701`, `A702` → retryable; `0124` → non-retryable; `A801` → non-retryable; `A900`, `Cxxx`, `0122`, `01xx`, `02xx` → non-retryable; unknown → non-retryable. Association-level: A-ASSOCIATE-RJ result 2 (transient) or provider reasons "temporary congestion"/"local limit exceeded" → retryable; result 1 (permanent) with source/reason "calling AE not recognized"/"called AE not recognized"/"application context not supported"/"protocol version not supported" → non-retryable (config error, alert); A-ABORT or TCP drop mid-operation → retryable.

### 4.5 Association management

Associations are owned by an `Assoc` object (one goroutine pair: reader + writer, or a single goroutine with deadlines). A pool per `(profile, role)` limits concurrency (`max_associations`); reuse requires the already-negotiated contexts to cover the next operation, else release and reopen. Orderly release: A-RELEASE-RQ then wait `release_timeout`, else A-ABORT. All timers use the injectable engine clock for tests.

### 4.6 Limits

`max_pdu` as profile; per-association object count unlimited; per object `max_object_size` (SCP default 4 GiB); DIMSE command ≤ 64 KiB; identifier (query keys) ≤ 4 MiB; `max_results` for C-FIND (default 1,000; excess → C-CANCEL sent, `truncated=true`).

### 4.7 Dictionary and UID tables

Embedded tables generated at build time (§13): ~5,000 data elements (tag, keyword, name, VR(s), VM, retired flag), SOP Class UIDs (storage, Q/R, verification, worklist, etc.), transfer syntax UIDs with properties (explicit/implicit, endianness, encapsulated, deflated, lossy), well-known UID names. Lookup APIs: by tag, by keyword; repeating-group handling; unknown private tags default VR `UN`.

### 4.8 Receive-side leniency (warnings, never failures unless unparseable)

Odd lengths, missing `(0008,0016)`/`(0008,0018)` (stored with warning; **required** for the SCP's C-STORE success: missing SOP Class/Instance UID → status `A900`-class `C000` "cannot understand"), UIDs with leading zeros/invalid characters (kept, warning), VR mismatches vs dictionary (trust the wire in explicit VR), unknown VR → `UN`.

---

## 5. Storage SCP (`dicom-scp` source)

### 5.1 Properties

| Property | Default | Notes |
|---|---|---|
| `ae_titles` | — | our called AE title(s) (≥ 1); case-sensitive exact match after trimming trailing spaces |
| `listen_address`, `port` | `0.0.0.0`, `11112` | |
| `tls.*` | off | `mllp.md` §6.1 (mTLS, peer allow-list, hot reload, TLS ≥ 1.2) |
| `calling_ae_allow` | required | list of exact titles or `*`-wildcards; `*` alone requires `i_understand`; AE titles are **not authentication** (documented) |
| `allowed_cidrs` | all | checked before reading the association request |
| `accepted_sop_classes` | all Storage SOP Classes + Verification | |
| `accept_transfer_syntaxes`, `accept_big_endian` | §4.2 | |
| `max_pdu` | 65,536 | |
| `max_associations` | 10 | plus `max_associations_per_ip` (default 4) and `max_associations_per_ae` (default 4) |
| `association_timeout` / `dimse_timeout` / `idle_timeout` | 30 s / 60 s / 60 s | |
| `max_object_size` | 4 GiB | |
| `inline_limit` | 64 KiB | |
| `dedupe` | `exact` | `none`; `exact` (same SOP Instance UID **and** same content hash → acknowledged, not ingested); `uid` (any repeat UID within `dedupe_retention` is acknowledged, not ingested) |
| `dedupe_retention` | 30 d | ingest key retention |
| `ack_policy` | `ON_RECEIPT_STORED` | §5.3 |
| `worklist_provider` | off | phase 2 (§8) |
| `charset_policy` | `reject` | §2.5 |
| `store_move_correlation` | true | §7.2 |

### 5.2 Receive algorithm (per C-STORE)

```
1. Command: C-STORE-RQ (SOP class, instance UID, Move Originator AE/MessageID if present). Validate against the negotiated context.
2. Admission: acquire IngestGate token (engine.md §5.1) — blocks BEFORE reading the data set (TCP back-pressure to the sender).
3. Stream the data set from P-DATA PDVs through the incremental dataset parser:
     - elements ≤ inline_limit → JSON tree
     - bulk elements → blob.Put (hash while writing)  (attachments.md)
     - sha256 of the raw dataset bytes is computed on the fly (for dedupe `exact`)
4. Build DICOM JSON (BulkDataURI refs), InboundMessage{Raw: json, Blobs: refs, SourceMap, IdempotencyKey}.
5. Dispatch (engine.md §5.2): T1 stores RAW + links blobs + ingest key.
   - ErrDuplicate -> status Success (idempotent), blobs of this copy released (lease expiry).
6. Respond C-STORE-RSP per §5.3. Loop for the next command on the association.
```

Memory per association: O(`max_pdu` + inline JSON); bulk never buffered. Crash after blob write and before T1 leaves **pending** blobs that GC removes (`attachments.md` §5).

### 5.3 C-STORE responses (ACK policy mapping)

| Situation | Status |
|---|---|
| T1 committed (`ON_RECEIPT_STORED`) / processing OK (`AFTER_*`) | `0000` |
| Duplicate acknowledged | `0000` |
| Parsed with coercion/dropped elements by our policy (e.g., `charset_policy` normalization, lenient VR fix) | `B000` (warning) only if `report_warnings: true` (default false → `0000`) |
| Engine busy/stopping/gate timeout (`gate_wait` 30 s) | `A700` |
| Object larger than `max_object_size`, blob store full | `A700` with Error Comment |
| Dataset unparseable / missing SOP Class or Instance UID | `C000` |
| Dataset SOP Class ≠ command SOP Class | `A900` |
| Source script/processing error under `AFTER_SOURCE_PROCESSING` / `AFTER_ALL_DESTINATIONS` | `0110`-class failure (`C0xx` configurable `failure_status`, default `0xC001`) with generic comment |
| `ack_timeout` | `A700` |

Error Comment (0000,0902) is generic (no PHI) unless `error_detail: true`.

### 5.4 Association admission

1. Parse A-ASSOCIATE-RQ; check protocol version, application context UID (`1.2.840.10008.3.1.1.1`).
2. Called AE ∈ `ae_titles` else RJ (result 1, source 1, reason 7); calling AE ∈ `calling_ae_allow` else RJ (reason 3); CIDR/TLS peer allow-lists per profile; user identity (if configured as required) else RJ (reason 1 / source 1 / result 1 "no reason").
3. Max associations (global/per-IP/per-AE) → RJ (result 2, source 3, reason 2 "local limit exceeded") — transient so senders retry.
4. Negotiate contexts (§4.2); if none acceptable → RJ (result 1, source 1, reason 1) after sending context-level rejections only if ≥ 1 accepted (else RJ).
5. `sourceMap.dicom_association_id` (ULID), calling/called AE, remote addr, TLS info.

### 5.5 `sourceMap`

`dicom_calling_ae`, `dicom_called_ae`, `dicom_remote_addr`, `dicom_remote_port`, `dicom_association_id`, `dicom_sop_class_uid`, `dicom_sop_instance_uid`, `dicom_transfer_syntax`, `dicom_study_uid`, `dicom_series_uid`, `dicom_modality`, `dicom_patient_id` (**PHI**; present only if `sourcemap_phi: true`, default false), `dicom_move_originator_ae`, `dicom_move_originator_msg_id`, `dicom_move_job` (from §7.2), `dicom_bytes`, `dicom_warnings`, `tls_*`.

### 5.6 Study-level batching (optional, phase 2)

`study_complete_timeout` groups instances per StudyInstanceUID and emits a **study manifest message** after N seconds of inactivity (`sourceMap.dicom_instances`, counts) — useful because DICOM has no end-of-study signal; v1 relies on per-instance messages plus auto-extracted metadata columns (`study_instance_uid`, etc.).

#### Default auto-extracted DICOM metadata (`ExtractDefaultMetadata(doc, assoc)`)

When `storage.auto_metadata = true` (default for Flows with a `dicom` input connector), the engine populates these typed, Bloom-indexed metadata columns automatically after parsing (before user filters/transformers run; scripts may override via `ctx.metadata:set(...)`):

| Column | Type | DICOM tag / source | Indexed | Sensitive |
|---|---|---|---|---|
| `patient_id` | `string` | `(0010,0020)` PatientID | `true` | `true` |
| `accession_number` | `string` | `(0008,0050)` AccessionNumber | `true` | `false` |
| `study_instance_uid` | `string` | `(0020,000D)` StudyInstanceUID | `true` | `false` |
| `series_instance_uid` | `string` | `(0020,000E)` SeriesInstanceUID | `true` | `false` |
| `sop_instance_uid` | `string` | `(0008,0018)` SOPInstanceUID | `true` | `false` |
| `sop_class_uid` | `string` | `(0008,0016)` SOPClassUID | `true` | `false` |
| `modality` | `string` | `(0008,0060)` Modality | `true` | `false` |
| `study_id` | `string` | `(0020,0010)` StudyID | `true` | `false` |
| `calling_ae` | `string` | Association Calling AE Title | `true` | `false` |
| `called_ae` | `string` | Association Called AE Title | `true` | `false` |

Absent or empty tags leave the column `NULL`.

---

## 6. Storage SCU (`dicom-sender` destination)

### 6.1 Properties

| Property | Default | Notes |
|---|---|---|
| `profile` | — | `dicom_ae` |
| `contexts_hint` | common storage classes | pre-proposed classes (each in Explicit/Implicit LE) to enable association reuse across SOP classes |
| `warning_is_success` | `true` | `B000/B006/B007/0001` → `SENT` with warning stored |
| `transfer_syntax_policy` | `as_is` | `as_is` (object's syntax; fail if peer does not accept), `native_fallback` (for **uncompressed** objects also propose Explicit/Implicit LE) |
| `max_object_size` | 4 GiB | |
| `threads` | 1 | = concurrent associations (≤ `max_associations`) |
| `cleanup_after_send` | `false` | unlink blobs after success is **not** supported (refcount by message; GC handles lifecycle) |

### 6.2 Algorithm

```
Send(msg):
  parse DICOM JSON (header) ; sop_class, ts := (0008,0016), (0002,0010)
  assoc := pool.Get(ctx_need={sop_class, ts})        // reuse or open with contexts_hint + this need
  stream: command (C-STORE-RQ, MessageID=next 16-bit id, priority MEDIUM) then data set built from JSON + blobs
          (elements sorted by tag; group 0002 omitted on the network; VR from JSON in Explicit; dictionary VR in Implicit)
  read C-STORE-RSP (pending statuses ignored) within dimse_timeout
  classify status (§4.4) -> outcome
```

Outcomes: success/warning → `SENT` (`connectorMap`: `dicom_status` hex, `dicom_status_class`, `dicom_peer_ae`, `dicom_assoc_id`, `dicom_bytes`, `dicom_duration_ms`); Failure → retryable/non-retryable per §4.4; `no_accepted_context`, missing blob (`ErrNotFound`), invalid JSON → non-retryable; connection/abort/timeouts → retryable (association discarded). Bulk data is streamed from the blob store (constant memory); the full dataset is never materialized.

### 6.3 Ordering and series

With `threads=1` instances are sent in queue order. No study-level atomicity exists in DICOM; partial studies are possible after failures (documented).

---

## 7. Query/Retrieve client operations (`dicom-op` destination, Lua `dicom.client`)

### 7.1 Operations

Message content for `dicom-op` is the **identifier** (query keys) as DICOM JSON (empty values = return keys). Properties: `profile`, `operation` (`echo`, `find`, `move`, `get`, `worklist`), `model` (`patient_root` | `study_root` (default) | `worklist`; legacy Patient/Study-Only models are not offered), `level` (`PATIENT|STUDY|SERIES|IMAGE`; default from `(0008,0052)` in the content), `move_destination` (AE title), `max_results` (1,000), `timeout`, `fail_on_empty` (false), `warning_policy` (`error` default | `success`), `wait_for_stores` (false), `store_wait_timeout` (300 s).

| Operation | Behaviour |
|---|---|
| **C-ECHO** | Verification SOP Class; `SENT` on status `0000`; RESPONSE `{"rtt_ms":…}` |
| **C-FIND** | Q/R Find SOP Class by model (Patient Root `1.2.840.10008.5.1.4.1.2.1.1`, Study Root `…2.2.1`, Modality Worklist `1.2.840.10008.5.1.4.31`); streams pending responses (`FF00/FF01`), collects up to `max_results` identifiers (then sends C-CANCEL, `truncated=true`), final `0000` → `SENT`; RESPONSE = JSON array of identifiers (DICOM JSON; > `max_response_bytes` → blob). `FF01` matches flagged `optional_keys_unsupported`. Empty result is success unless `fail_on_empty` |
| **C-MOVE** | Q/R Move SOP Class by model; `MoveDestination` = `move_destination` (must be an AE the **remote** PACS is configured to know, with our SCP's host/port — documented prerequisite shown in the GUI); pending responses update counters (`remaining/completed/failed/warning`); final `0000` → `SENT`; `B000` (sub-operations complete with failures) → per `warning_policy` with the failed SOP Instance UIDs from `(0008,0058)` listed; `A801` (move destination unknown) → non-retryable config error with a precise hint; `A701/A702` retryable; `FE00` cancelled → error. RESPONSE = `{status, completed, failed, warning, remaining, failed_uids[], job_id}` |
| **C-GET** | Q/R Get SOP Class; proposes the storage SOP classes (from `get_sop_classes`, default common set) with **SCP role selection**; C-STORE sub-operations arrive on the same association: each instance is received like §5.2 (blobs; **temporary** — unlinked blobs expire after `temp_ttl` 1 h unless linked), counted against `max_instances` (1,000) / `max_bytes` (4 GiB) (exceeded → C-CANCEL, `truncated`). RESPONSE = JSON array of instance datasets (blob refs) + final status counts; used from scripts to feed pipelines (§9) |
| **MWL C-FIND** | `model=worklist`; keys incl. `ScheduledProcedureStepSequence` item; same as C-FIND |

### 7.2 C-MOVE correlation with our Storage SCP

DIMSE Message IDs are 16-bit. The client allocates the next unused id from `dicom_move_jobs` (rolling window; ids of unfinished jobs are skipped) and records:

```sql
CREATE TABLE dicom_move_jobs (
    job_id TEXT PRIMARY KEY, flow_id TEXT, profile TEXT, calling_ae TEXT, message_id INTEGER NOT NULL,
    destination_ae TEXT, level TEXT, keys_hash BLOB, started_at INTEGER NOT NULL, finished_at INTEGER,
    final_status INTEGER, completed INTEGER, failed INTEGER, warning INTEGER,
    stores_received INTEGER NOT NULL DEFAULT 0, last_store_at INTEGER
);
CREATE INDEX idx_dmj_open ON dicom_move_jobs(calling_ae, message_id, finished_at);
```

When the PACS opens a **new association** to our SCP and sends C-STORE-RQs carrying `MoveOriginatorApplicationEntityTitle = calling_ae` and `MoveOriginatorMessageID = message_id` (as DIMSE requires for sub-operations), the SCP resolves the open job, sets `sourceMap.dicom_move_job` and increments `stores_received`. `wait_for_stores` waits (polling the table; no coupling to the SCP goroutines) until `stores_received ≥ completed` (from C-MOVE counts) or `store_wait_timeout`; timeout → retryable error `stores_missing` (the retry re-issues the move: instances already ingested are deduplicated by the SCP). Jobs are pruned after 7 days. Peers that do **not** echo the originator fields still work (no correlation; `wait_for_stores` falls back to quiet-period detection `store_quiet_period` default 30 s).

---

## 8. Worklist provider (phase 2)

`dicom-scp` with `worklist_provider: true` answers **Modality Worklist C-FIND** (SOP class `1.2.840.10008.5.1.4.31`) from a store fed by the `dicom-worklist` destination:

- **Store:** `dicom_worklist(flow_id, item_key TEXT PRIMARY KEY, dataset_json, patient_id, accession_number, modality, station_ae, sps_start_ts, status, updated_at, expires_at)`; `item_key` = `AccessionNumber|ScheduledProcedureStepID` (configurable template).
- **`dicom-worklist` destination:** message content = a worklist item (DICOM JSON built by a transformer from HL7 ORM/OMG or FHIR ServiceRequest); operations `upsert` (default), `delete`, `cancel` (set status `DISCONTINUED`/remove); `expires_after` default 7 days from the scheduled start.
- **Matching (PS3.4 C.2.2.2):** single-value (exact), list of UIDs, universal (empty value matches all), wildcard (`*`, `?` for LO/SH/PN/AE/CS/…; case-sensitive except PN, per standard), range (`-` for DA/TM/DT), sequence matching (items matched recursively; `ScheduledProcedureStepSequence` required with ≥ 1 item), combined AND semantics; **return keys** = requested elements present in the stored item; response identifiers limited to the requested attributes plus required ones; `max_results` (default 500); cancel honoured.
- Responses: pending `FF00` per match, final `0000`; unsupported matching on a key → `FF01` pending with warning flag; unknown SOP class/model → association-level context rejection; empty store → immediate `0000`.
- MPPS (N-CREATE/N-SET) and Storage Commitment are **not** provided in v1 (list as later services).

---

## 9. Lua `dicom` module (profile type `dicom_ae`; grants `c_echo|c_find|c_move|c_get|c_store|worklist`; errors per `luastd.md` §4 with `kind="dicom"`, `status` = DICOM status, `retryable` per §4.4)

```lua
dicom.parse(json_text | part10_bytes | blob_ref) → Document        dicom.new() → Document
dicom.to_json(doc) → string                                         dicom.to_part10(doc[, {transfer_syntax=…}]) → blob ref (or bytes ≤ 16 MiB with {inline=true})
dicom.uid([root]) → string        dicom.is_uid(s)                   dicom.dictionary.lookup("PatientName" | "00100010") → {tag,keyword,vr,vm,name,retired}
dicom.pn.parse("Doe^John^Q^Dr^Jr") → {family=,given=,middle=,prefix=,suffix=}   dicom.pn.format(t)   dicom.pn.from_hl7(xpn_text)   dicom.pn.to_hl7(t)
dicom.date.from_hl7(ts) / to_hl7(da, tm) / range("20240101-20240131")       dicom.age("20200101", "20240615") → "004Y"
dicom.deidentify(doc, {profile="basic", retain={"uids","long_modif_dates","patient_chars","device_identity"}, secret="secret_name", date_shift_days=30}) → Document  (§11)

local c = dicom.client("pacs_main")
c:echo() → {ok=true, rtt_ms=n}
c:find{ model="study", level="STUDY", keys={ PatientID="123", StudyDate="20240101-", ModalitiesInStudy="", StudyInstanceUID="" }, max_results=500 } → array of Documents, meta
c:move{ model="study", destination="JOY_CONNECT_SCP", keys={ StudyInstanceUID="1.2.3" }, wait_for_stores=true, store_wait_timeout=300 }
        → { status=0, completed=n, failed=0, warning=0, failed_uids={}, job_id="…" }
c:get{ model="study", keys={…}, max_instances=100, max_bytes=2^30 } → array of Documents with blob refs (temporary; attach to keep: ctx.attach(ref))
c:store(doc_or_blob_ref[, {transfer_syntax=…}]) → { status=0, class="success"|"warning" }
c:worklist{ keys={ PatientID="", ScheduledProcedureStepSequence={ { Modality="CT", ScheduledProcedureStepStartDate="20240101" } } } } → array of Documents
dicom.move_status(job_id) → { final_status=, completed=, failed=, stores_received=, finished=bool }
```

`keys` tables map keyword → value (string, array for VM>1, nested array-of-tables for sequences); VRs come from the dictionary; unknown keys require `{keyword={vr="LO", value="x"}}`. All calls obey the external-call budget, timeouts and grants; `get`/`move` hold an association for their duration.

**Script connector pattern for "pull studies on demand":** an HL7 ORM/ORU flow's destination `script` calls `c:move{…}` toward our Storage SCP flow; the SCP flow ingests the images (with `dicom_move_job`), a transformer extracts metadata, destinations forward them.

---

## 10. DICOMweb (phase 2)

Built on `connector-webservice.md` (egress, auth, TLS) with streaming multipart:

- **STOW-RS client** (`dicomweb-sender`): `POST [base]/studies[/{study}]` with `multipart/related; type="application/dicom"`; each part streamed from the message (Part 10 built on the fly from JSON + blobs, in the object's transfer syntax); response (`200`, `202`, `409`) parsed: `ReferencedSOPSequence`/`FailedSOPSequence` with failure reasons (`0110` processing failure → retryable? default non-retryable; `A700`/`0211`-class mapped per §4.4) → per-instance results; whole request fails (`ERROR`) if any instance fails unless `partial_ok`.
- **STOW-RS listener** route (`http-listener` protocol `dicomweb`): parses `multipart/related` **streaming** (no buffering), one message per instance (same JSON/blob form as §5), responds with the STOW response document (`200`/`202`/`409`), auth per route.
- **QIDO-RS / WADO-RS clients** in Lua (`dicomweb.client(profile)`): `qido("studies", {PatientID="…", limit=50})` → array of Documents; `wado_instance(study, series, instance[, {transfer_syntax=}])` → blob ref (streamed); `wado_metadata(study)`; `wado_frames(…)` returns blob refs; `accept` negotiation incl. `transfer-syntax=*`.
- Limits: part size ≤ `max_object_size`, parts per request ≤ 10,000.

---

## 11. De-identification (phase 2)

`dicom.deidentify` implements the **Basic Application Level Confidentiality Profile** (PS3.15 Annex E) from an embedded action table (`D` dummy, `Z` zero-length, `X` remove, `K` keep, `C` clean, `U` replace UID) with these options in v1: Retain UIDs, Retain Device Identity, Retain Patient Characteristics, Retain Longitudinal Temporal Information with **Modified Dates** (per-patient date shift: `offset = HMAC(secret, PatientID) mod (2·N+1) − N` days, constant for a patient so intervals are preserved; time-of-day kept), Clean Descriptors (descriptions removed, not NLP-cleaned). Not in v1: Clean Pixel Data, Clean Graphics, Clean Structured Content.

Details: UIDs remapped deterministically `2.25.<decimal(UUIDv5(HMAC-derived namespace, old UID))>` so all instances of a study stay consistent; `PatientName`/`PatientID` replaced by a keyed pseudonym (`secret` + patient id → base32, fixed length) unless a mapping table is provided via a `lookup` table; private elements removed; `(0012,0062) PatientIdentityRemoved=YES`, `(0012,0063) DeidentificationMethod`, `(0012,0064)` code sequence set; instances with `(0028,0301) BurnedInAnnotation = YES` are **rejected** by default (`reject_burned_in=true`) because pixel PHI cannot be removed; the result is **not a certified anonymization** and the GUI/docs say so. The secret comes from a named secret (never inline); the same secret yields the same mapping across runs (documented trade-off).

---

## 12. Security, PHI, observability

- **PHI:** datasets are PHI. No element values in logs, metrics, errors; `sourceMap` PHI fields off by default; message viewer masks per rules; blobs encrypted at rest when the flow enables `encrypt_content`; downloads audited (`attachments.md` §6).
- **Network exposure:** SCP listener should sit behind firewall/VLAN rules; defaults require explicit `calling_ae_allow` and `allowed_cidrs`; TLS (mTLS recommended); AE title spoofing documented; per-IP/per-AE association caps; slow-association (ARTIM) and idle timeouts; PDU/size limits; no filesystem names derived from remote input (blobs are content-addressed).
- **Parser hardening** per §2.6; fuzzing required (§14).
- **Egress:** client associations obey the profile's host/CIDR policy; metadata/cloud endpoints blocked by default for DICOMweb.
- **Metrics** (labels `flow`, `connector`, `peer`): `joyconnect_dicom_associations_total{role,result}`, `_associations_open`, `_assoc_seconds`, `_rejects_total{reason}`, `_pdu_bytes_total{dir}`, `_dimse_total{op,status_class}`, `_dimse_seconds{op}`, `_instances_received_total`, `_instances_sent_total`, `_bytes_received_total`, `_bytes_sent_total`, `_duplicates_total`, `_move_jobs_open`, `_move_stores_total`, `_parse_warnings_total{code}`, `_charset_unsupported_total`.
- **Alerts:** `dicom_scp_rejecting` (spike in rejects), `dicom_peer_unreachable`, `dicom_move_stores_missing`, `dicom_cert_expiry`.

---

## 13. Dictionary, SOP classes, licensing

Tables are generated by `go generate` from the **machine-readable DICOM standard** (PS3.6 data dictionary, UID tables from PS3.6 Annex A, SOP class lists from PS3.4) checked into `internal/dicom/gen/` as versioned source data with the standard edition (e.g., `2024e`) and attribution. The generator is deterministic and its output is committed; CI verifies regeneration yields identical bytes. **Licensing note:** the DICOM standard is publicly available from NEMA; redistribution of derived tag/UID tables is common practice (dcmtk, dcm4che, pydicom), but the spike (§15) records the exact terms/attribution before the first release.

Update policy: new standard editions are adopted by regenerating the tables in a normal PR (new SOP classes/tags only add entries; retired flags updated).

---

## 14. Tests

1. **Codec:** PS3.5 encoding vectors (implicit/explicit VR LE, BE read, SQ with defined and undefined lengths, nested items, OB/OW/UN, odd lengths, encapsulated pixel data with BOT/fragments, deflated) — byte-exact encode/decode round trips; DICOM JSON ↔ dataset round trip against reference outputs from pydicom/`dcm2json` for a synthetic corpus (PN groups, multi-valued, empty values, private tags, sequences, InlineBinary, BulkDataURI, `DS` precision text, signed/unsigned ranges, AT, OV/SV/UV); VR validation vectors per §2.3 (valid/invalid/boundary: leap day, `DT` partial/offset, UID leading zeros, `CS` charset); charset round trips (`ISO_IR 6/100/192/144/126`, plus `dicom_charsets` build: `GB18030`, `ISO 2022 IR 87`); `bytewise` pass-through losslessness; UID vectors (§2.7); dictionary lookups (tag/keyword/repeating groups/private).
2. **Upper layer:** PDU encode/decode golden vectors (A-ASSOCIATE-RQ/AC with contexts, roles, user identity, extended negotiation), state-machine tests (all legal/illegal PDU sequences), timers (ARTIM), fragmentation at max PDU, abort handling, malformed PDUs.
3. **SCP/SCU behaviour:** association admission matrix (called/calling AE, CIDR, TLS peer, limits → exact RJ result/source/reason), C-STORE statuses (§5.3), dedupe modes, backpressure (gate full → no data read → sender blocks), 4 GiB object constant memory (≤ 64 MiB RSS growth), crash injection (before/after blob write, before/after T1) → no loss, no duplicates; transfer syntax matrix (all uncompressed + deflated + JPEG baseline/lossless, JPEG 2000, JPEG-LS, RLE pass-through byte-exact), `no_accepted_context`, native conversions.
4. **Q/R client:** C-ECHO, C-FIND (patient/study/series/image levels, wildcard/range/sequence keys, cancel after `max_results`, `FF01`), C-MOVE (counts, `B000` failed UIDs, `A801`, correlation via Move Originator fields incl. 16-bit id wrap and reuse), C-GET (role selection, temp blobs expiry/attach), MWL C-FIND; timeouts and aborts mid-operation.
5. **Interop (CI containers):** dcmtk (`storescu`, `storescp`, `findscu`, `movescu`, `getscu`, `echoscu`, `wlmscpfs`), dcm4che tools, pynetdicom scripts, **Orthanc** as PACS (store, find, move to our SCP, get), TLS variants (TLS 1.2/1.3, mTLS, wrong CA/expired); each tool's documented behaviours encoded as tests; conformance statement draft generated from the implementation (SOP classes, transfer syntaxes, roles) and diffed in CI.
6. **Worklist (phase 2):** PS3.4 matching vectors (single/list/universal/wildcard/range/sequence), expiry, upsert/delete, `findscu -W` interop.
7. **DICOMweb (phase 2):** multipart streaming with large parts, STOW response parsing (`200/202/409`), QIDO/WADO clients against Orthanc's DICOMweb plugin.
8. **De-identification (phase 2):** action-table vectors for a corpus covering Table E.1-1 tags, deterministic UID/date/pseudonym mapping (stability across runs, differing secrets differ), sequences/private handling, burned-in rejection, idempotence (`deidentify(deidentify(x))` equals `deidentify(x)` apart from method codes).
9. **Fuzz:** `FuzzPDU`, `FuzzDataset` (all transfer syntaxes), `FuzzDICOMJSON`, `FuzzPath`, `FuzzVRValue`, `FuzzMultipart`; malformed corpus (truncated, huge lengths, nested undefined lengths, circular-looking item streams, invalid VRs, odd lengths, deflate bombs); invariants: no panic, bounded memory/time, errors not wrong data.
10. **Benchmarks (reference machine):** SCP ingest ≥ 200 MB/s loopback (200 × 5 MB CT), header-only dataset → JSON ≤ 100 µs, dictionary lookup ≤ 100 ns, association setup ≤ 2 ms loopback, C-FIND 1,000 matches ≤ 200 ms.
11. **Acceptance:** all green under `-race`; coverage ≥ 85 % for `internal/dicom` and the data type; no third-party imports in the core build; interop suites pass; dependency budget holds; `go vet`/`staticcheck` clean.

---

## 15. Spikes (M0 for the build-vs-adopt decision, then M3/M4)

| # | Question | Decision rule |
|---|---|---|
| 1 | **Build vs adopt** the Upper Layer/DIMSE and dataset codec: evaluate `github.com/suyashkumar/dicom` (parsing), `github.com/grailbio/go-netdicom` (network, maintenance status), others, against the supply-chain policy (SPEC §2.2) and streaming needs | Adopt only if maintained, streaming-capable, small tree, permissive licence; otherwise implement in-repo (this spec assumes in-repo). Record a decision note |
| 2 | Streaming parse of a 4 GiB dataset into blobs with a constant memory profile | tune buffer sizes; split parser into header/bulk phases |
| 3 | Dictionary/UID table licensing and generation pipeline from the official sources | §13 |
| 4 | Real PACS behaviour: Move Originator fields echoed on sub-operation C-STOREs (Orthanc, dcm4chee, vendor PACS), AE registration requirements for C-MOVE destinations | document per product; quiet-period fallback (§7.2) |
| 5 | Charset coverage needed by users (survey sample datasets) | decide default build tags |
| 6 | Transfer syntax passthrough interoperability with modalities that propose only Implicit LE | document; consider native conversion defaults |

---

## 16. Acceptance and amendments

Acceptance: §14.11 plus the decision note from spike 1, a generated DICOM Conformance Statement skeleton (`docs/dicom-conformance.md`) committed and CI-checked, and a documented operations guide (AE configuration, firewalling, PACS-side registration for C-MOVE).

Amendments elsewhere:

1. `attachments.md`: DICOM blob semantics (§2.1 here) — value bytes in the dataset's transfer syntax.
2. `engine.md` §5: `InboundMessage.Blobs`, `Dispatch` returns `ErrBusy` with `gate_wait` semantic used by §5.3 (already defined).
3. `SPEC.md` §4: add `dicom` to data types; §6/§7: built-ins `dicom-scp`, `dicom-sender`, `dicom-op`, later `dicom-worklist`, `dicomweb-*`; §16 milestones.
4. `luastd.md` §2.1 / §8.3: profile type `dicom_ae` and module `dicom` as specified in §3 and §9 here.
