// SPDX-License-Identifier: MPL-2.0

export type ScriptEditorLanguage = "lua" | "js";

export type LuaScriptContext =
  | "filter"
  | "transformer"
  | "response_transformer"
  | "preprocess"
  | "postprocess"
  | "on_deploy"
  | "on_undeploy"
  | "script_source"
  | "script_dest"
  | "library"
  | "any";

export interface LuaSnippet {
  id: string;
  title: string;
  category: string;
  description: string;
  code: string;
  contexts?: readonly LuaScriptContext[];
}

export interface LuaVariableRef {
  id: string;
  label: string;
  insert: string;
  description: string;
  contexts: readonly LuaScriptContext[];
}

export const LUA_SNIPPET_CATEGORIES: readonly string[] = [
  "Message & HL7 v2",
  "Conversions",
  "Logging & Alerts",
  "Maps, State & Lookups",
  "Database",
  "HTTP, SOAP, Mail & Files",
  "FHIR & DICOM",
  "Date/Time, Text & Crypto",
];

export const LUA_REFERENCE_SNIPPETS: readonly LuaSnippet[] = [
  // Message & HL7 v2
  {
    id: "msg-get",
    title: "Read Field (msg:get)",
    category: "Message & HL7 v2",
    description: "Read a field or component value by canonical path.",
    code: 'local val = msg:get("PID.5.1") or ""\n',
  },
  {
    id: "msg-set",
    title: "Set Field (msg:set)",
    category: "Message & HL7 v2",
    description: "Set a field or component value on the parsed message.",
    code: 'msg:set("PID.5.1", "DOE")\n',
  },
  {
    id: "msg-exists",
    title: "Check Field Exists",
    category: "Message & HL7 v2",
    description: "Check whether a path exists and is non-empty.",
    code: 'if msg:exists("PID.3.1") then\n  local mrn = msg:get("PID.3.1")\nend\n',
  },
  {
    id: "msg-get-all",
    title: "Read Repeating Fields",
    category: "Message & HL7 v2",
    description: "Read all repeated occurrences at a path as a Lua table.",
    code: 'local items = msg:get_all("OBX.5")\nfor i, v in ipairs(items) do\n  ctx.log:info("OBX[" .. i .. "]=" .. v)\nend\n',
  },
  {
    id: "msg-each",
    title: "Iterate Segments (msg:each)",
    category: "Message & HL7 v2",
    description: "Iterate over repeating segments matching a prefix.",
    code: 'for seg in msg:each("OBX") do\n  ctx.log:info(seg:path(), seg:get("5") or "")\nend\n',
  },
  {
    id: "msg-add-seg",
    title: "Add HL7 Segment",
    category: "Message & HL7 v2",
    description: "Append a new HL7 v2 segment to the message.",
    code: 'msg:add_segment("NTE|1||Added by Joy Connect")\n',
  },
  {
    id: "msg-remove-seg",
    title: "Remove HL7 Segment",
    category: "Message & HL7 v2",
    description: "Remove an HL7 v2 segment by name and 1-based index.",
    code: 'msg:remove_segment("NTE", 1)\n',
  },
  {
    id: "msg-to-string",
    title: "Serialize Message to String",
    category: "Message & HL7 v2",
    description: "Serialize the parsed document to its wire-format string.",
    code: "local raw_out = msg:to_string()\n",
  },
  {
    id: "hl7-ack",
    title: "Build HL7 v2 ACK (AA)",
    category: "Message & HL7 v2",
    description: "Generate a positive HL7 v2 application accept ACK.",
    code: 'local ack = hl7.ack(msg, "AA", "Accepted")\nlocal ack_str = ack:to_string()\n',
  },
  {
    id: "hl7-nack",
    title: "Build HL7 v2 NACK (AE)",
    category: "Message & HL7 v2",
    description: "Generate an HL7 v2 application error NACK.",
    code: 'local nack = hl7.ack(msg, "AE", "Processing error")\nlocal nack_str = nack:to_string()\n',
  },
  {
    id: "hl7-parse",
    title: "Parse HL7 v2 String",
    category: "Message & HL7 v2",
    description: "Parse a raw HL7 v2 string into a document object.",
    code: 'local doc, err = hl7.parse(raw_hl7)\nif not doc then\n  ctx.log:error("HL7 parse failed: " .. tostring(err))\nend\n',
  },
  {
    id: "hl7-new",
    title: "New HL7 v2 Message",
    category: "Message & HL7 v2",
    description: "Create a new empty HL7 v2 message document.",
    code: 'local out = hl7.new()\nout:set("MSH.9", "ADT^A01")\n',
  },
  {
    id: "hl7-escape",
    title: "Escape / Unescape HL7 Text",
    category: "Message & HL7 v2",
    description: "Escape or unescape HL7 v2 delimiter characters.",
    code: "local escaped = hl7.escape(val)\nlocal plain = hl7.unescape(escaped)\n",
  },

  // Conversions
  {
    id: "conv-hl7-xml",
    title: "Convert HL7 v2 to XML",
    category: "Conversions",
    description: "Convert an HL7 v2 document into an XML document.",
    code: 'local xml_doc, err = convert.hl7_to_xml(msg)\nif err then error(err) end\n',
  },
  {
    id: "conv-xml-hl7",
    title: "Convert XML to HL7 v2",
    category: "Conversions",
    description: "Convert an XML document into an HL7 v2 document.",
    code: 'local hl7_doc, err = convert.xml_to_hl7(msg)\nif err then error(err) end\n',
  },
  {
    id: "conv-hl7-json",
    title: "Convert HL7 v2 to JSON",
    category: "Conversions",
    description: "Convert an HL7 v2 document into a JSON document.",
    code: 'local json_doc, err = convert.hl7_to_json(msg)\nif err then error(err) end\n',
  },
  {
    id: "conv-xml-json",
    title: "Convert XML to JSON",
    category: "Conversions",
    description: "Convert an XML document into a JSON document.",
    code: 'local json_doc, err = convert.xml_to_json(msg)\nif err then error(err) end\n',
  },
  {
    id: "conv-json-xml",
    title: "Convert JSON to XML",
    category: "Conversions",
    description: "Convert a JSON document into an XML document.",
    code: 'local xml_doc, err = convert.json_to_xml(msg)\nif err then error(err) end\n',
  },
  {
    id: "json-decode",
    title: "Decode JSON String",
    category: "Conversions",
    description: "Decode a JSON string into a Lua table.",
    code: 'local obj, err = json.decode(raw_json)\nif not obj then error(err) end\n',
  },
  {
    id: "json-encode",
    title: "Encode Table to JSON",
    category: "Conversions",
    description: "Encode a Lua table into a JSON string.",
    code: 'local out = json.encode({ id = ctx.message_id, ok = true })\n',
  },
  {
    id: "xml-xpath",
    title: "Parse XML & Query XPath",
    category: "Conversions",
    description: "Parse XML text and evaluate an XPath expression.",
    code: 'local doc, err = xml.parse(raw_xml)\nif not doc then error(err) end\nlocal matches = xml.xpath(doc, "//Patient/Name")\n',
  },
  {
    id: "csv-parse",
    title: "Parse CSV Text",
    category: "Conversions",
    description: "Parse delimited/CSV text into rows (supports header option).",
    code: 'local rows, err = csv.parse(raw_csv, { delimiter = ",", header = true })\nif not rows then error(err) end\n',
  },
  {
    id: "csv-encode",
    title: "Encode Table to CSV",
    category: "Conversions",
    description: "Encode a 2D array table into CSV text.",
    code: 'local out, err = csv.encode({ { "id", "name" }, { "1", "Jane" } })\nif err then error(err) end\n',
  },

  // Logging & Alerts
  {
    id: "log-info",
    title: "Log an Info Statement",
    category: "Logging & Alerts",
    description: "Emit a structured info log entry.",
    code: 'ctx.log:info("Processed message " .. tostring(ctx.message_id))\n',
  },
  {
    id: "log-warn",
    title: "Log a Warning Statement",
    category: "Logging & Alerts",
    description: "Emit a structured warning log entry.",
    code: 'ctx.log:warn("Unexpected value encountered")\n',
  },
  {
    id: "log-error",
    title: "Log an Error Statement",
    category: "Logging & Alerts",
    description: "Emit a structured error log entry.",
    code: 'ctx.log:error("Processing failed: " .. tostring(err))\n',
  },
  {
    id: "log-debug",
    title: "Log a Debug Statement",
    category: "Logging & Alerts",
    description: "Emit a structured debug log entry.",
    code: 'ctx.log:debug("Debug detail")\n',
  },
  {
    id: "alert-emit",
    title: "Trigger an Alert",
    category: "Logging & Alerts",
    description: "Emit an operational alert through the engine alert sink.",
    code: 'alert.emit("warn", "FLOW_ALERT", "Attention required for message " .. tostring(ctx.message_id))\n',
  },
  {
    id: "metrics-inc",
    title: "Increment Custom Metric",
    category: "Logging & Alerts",
    description: "Increment a custom counter metric with labels.",
    code: 'metrics.inc("custom_messages_total", 1, { flow = ctx.flow_id })\n',
  },

  // Maps, State & Lookups
  {
    id: "map-flow",
    title: "Flow Map Get / Set",
    category: "Maps, State & Lookups",
    description: "Read and write per-message flow map variables.",
    code: 'local val = ctx.flow_map:get("key", "")\nctx.flow_map:set("key", val)\n',
  },
  {
    id: "map-source",
    title: "Read Source Map",
    category: "Maps, State & Lookups",
    description: "Read an immutable entry from the inbound source map.",
    code: 'local src = ctx.source_map:get("remote_addr", "")\n',
  },
  {
    id: "map-connector",
    title: "Connector Map Get / Set",
    category: "Maps, State & Lookups",
    description: "Read and write connector-scoped map variables.",
    code: 'local val = ctx.connector_map:get("key", "")\nctx.connector_map:set("key", val)\n',
  },
  {
    id: "map-global-flow",
    title: "Global Flow Map Get / Set",
    category: "Maps, State & Lookups",
    description: "Share in-memory state across messages in this flow.",
    code: 'local count = ctx.global_flow_map:get("count", 0)\nctx.global_flow_map:set("count", count + 1)\n',
  },
  {
    id: "metadata-set",
    title: "Set Metadata Column",
    category: "Maps, State & Lookups",
    description: "Populate a declared indexed metadata column for search.",
    code: 'ctx.metadata:set("patient_id", msg:get("PID.3.1") or "")\n',
  },
  {
    id: "lookup-get",
    title: "Lookup Table Value",
    category: "Maps, State & Lookups",
    description: "Query a read-only code mapping lookup table.",
    code: 'local mapped = lookup.get("codes", key, "UNKNOWN")\n',
  },
  {
    id: "kv-get-set",
    title: "Persistent KV Get / Set",
    category: "Maps, State & Lookups",
    description: "Store durable flow-scoped state with optional TTL (seconds).",
    code: 'local prev = kv.get("last_id")\nkv.set("last_id", ctx.message_id, 3600)\n',
  },
  {
    id: "kv-incr",
    title: "Persistent KV Counter",
    category: "Maps, State & Lookups",
    description: "Atomically increment a durable flow-scoped counter.",
    code: 'local seq, err = kv.incr("msg_seq", 1)\nif err then error(err) end\n',
  },

  // Database
  {
    id: "db-query",
    title: "Perform Parameterized Database Query",
    category: "Database",
    description: "Open a granted DB connection profile and run a SELECT query.",
    code: [
      'local conn, err = db.open("my-db-profile")',
      "if not conn then error(err) end",
      'local rows, qerr = conn:query("SELECT id, name FROM patients WHERE mrn = ?", mrn)',
      "conn:close()",
      "if qerr then error(qerr) end",
      "",
    ].join("\n"),
  },
  {
    id: "db-query-one",
    title: "Query Single Database Row",
    category: "Database",
    description: "Fetch at most one row using a parameterized query.",
    code: [
      'local conn, err = db.open("my-db-profile")',
      "if not conn then error(err) end",
      'local row, qerr = conn:query_one("SELECT id, name FROM patients WHERE mrn = ?", mrn)',
      "conn:close()",
      "if qerr then error(qerr) end",
      "",
    ].join("\n"),
  },
  {
    id: "db-exec",
    title: "Perform Parameterized Database Update",
    category: "Database",
    description: "Run an INSERT/UPDATE/DELETE via a write-granted DB profile.",
    code: [
      'local conn, err = db.open("my-db-profile")',
      "if not conn then error(err) end",
      'local res, eerr = conn:exec("UPDATE orders SET status = ? WHERE id = ?", "SENT", order_id)',
      "conn:close()",
      "if eerr then error(eerr) end",
      "",
    ].join("\n"),
  },

  // HTTP, SOAP, Mail & Files
  {
    id: "http-request",
    title: "Perform HTTP Request",
    category: "HTTP, SOAP, Mail & Files",
    description: "Call an allow-listed HTTP connection profile.",
    code: [
      'local resp, err = http.request("my-http-profile", {',
      '  method = "POST",',
      '  path = "/events",',
      '  headers = { ["Content-Type"] = "application/json" },',
      '  body = json.encode({ id = ctx.message_id }),',
      "})",
      "if not resp then error(err) end",
      "",
    ].join("\n"),
  },
  {
    id: "soap-call",
    title: "Invoke SOAP Action",
    category: "HTTP, SOAP, Mail & Files",
    description: "Call a SOAP endpoint using a granted WSDL/HTTP profile.",
    code: 'local resp, err = soap.call("my-soap-profile", "urn:Submit", "<Payload/>")\nif not resp then error(err) end\n',
  },
  {
    id: "graphql-query",
    title: "Run GraphQL Query",
    category: "HTTP, SOAP, Mail & Files",
    description: "Send a GraphQL query via a granted HTTP profile.",
    code: 'local resp, err = graphql.query("my-http-profile", "query($id: ID!) { patient(id: $id) { id } }", { id = "123" })\nif not resp then error(err) end\n',
  },
  {
    id: "mail-send",
    title: "Send an Email",
    category: "HTTP, SOAP, Mail & Files",
    description: "Send an email through a granted SMTP connection profile.",
    code: [
      'local ok, err = mail.send("my-smtp-profile", {',
      '  to = { "ops@example.org" },',
      '  subject = "Alert: " .. tostring(ctx.message_id),',
      '  body = "Message processed.",',
      "})",
      "if not ok then error(err) end",
      "",
    ].join("\n"),
  },
  {
    id: "file-read",
    title: "Read File (Profile)",
    category: "HTTP, SOAP, Mail & Files",
    description: "Read a relative path from a granted file connection profile.",
    code: 'local content, err = file.read("my-file-profile", "inbox/sample.txt")\nif not content then error(err) end\n',
  },
  {
    id: "file-write",
    title: "Write File (Profile)",
    category: "HTTP, SOAP, Mail & Files",
    description: "Write a relative path into a granted file connection profile.",
    code: 'local ok, err = file.write("my-file-profile", "outbox/msg.txt", msg:to_string())\nif not ok then error(err) end\n',
  },

  // FHIR & DICOM
  {
    id: "fhir-validate",
    title: "Validate FHIR Resource",
    category: "FHIR & DICOM",
    description: "Validate a FHIR JSON payload against R4/R4B/R5 rules.",
    code: 'local valid, outcome = fhir.validate(msg:to_string(), "R4")\nif not valid then ctx.log:warn(outcome) end\n',
  },
  {
    id: "fhir-read",
    title: "Read FHIR Resource",
    category: "FHIR & DICOM",
    description: "Fetch a FHIR resource via a granted FHIR connection profile.",
    code: 'local body, err = fhir.read("my-fhir-profile", "Patient", patient_id)\nif not body then error(err) end\n',
  },
  {
    id: "fhir-create",
    title: "Create FHIR Resource",
    category: "FHIR & DICOM",
    description: "POST a FHIR resource via a granted FHIR connection profile.",
    code: 'local res, err = fhir.create("my-fhir-profile", msg:to_string())\nif not res then error(err) end\n',
  },
  {
    id: "dicom-deidentify",
    title: "De-identify DICOM Dataset",
    category: "FHIR & DICOM",
    description: "Apply the DICOM Basic Confidentiality Profile to a JSON dataset.",
    code: 'local clean, err = dicom.deidentify(msg:to_string(), { profile = "basic" })\nif not clean then error(err) end\n',
  },
  {
    id: "dicom-uid",
    title: "Generate DICOM UID",
    category: "FHIR & DICOM",
    description: "Generate a UUID-derived valid DICOM UID.",
    code: "local uid = dicom.uid()\n",
  },
  {
    id: "dicom-worklist",
    title: "Query DICOM Worklist",
    category: "FHIR & DICOM",
    description: "Perform a Modality Worklist C-FIND on a granted DICOM AE profile.",
    code: 'local items, err = dicom.worklist("my-dicom-ae", "{}")\nif not items then error(err) end\n',
  },

  // Date/Time, Text & Crypto
  {
    id: "hl7-now",
    title: "Current HL7 Timestamp",
    category: "Date/Time, Text & Crypto",
    description: "Format the deterministic current UTC time as an HL7 TS string.",
    code: "local ts = hl7.format(hl7.now())\n",
  },
  {
    id: "time-now",
    title: "Current UTC ISO Time",
    category: "Date/Time, Text & Crypto",
    description: "Get the current UTC timestamp formatted as ISO 8601.",
    code: 'local ts = time.now():format("%Y-%m-%dT%H:%M:%SZ")\n',
  },
  {
    id: "uuid-v4",
    title: "Generate UUID v4",
    category: "Date/Time, Text & Crypto",
    description: "Generate a random RFC 4122 UUID v4.",
    code: "local id = uuid.v4()\n",
  },
  {
    id: "uuid-v7",
    title: "Generate UUID v7",
    category: "Date/Time, Text & Crypto",
    description: "Generate a time-ordered UUID v7.",
    code: "local id = uuid.v7()\n",
  },
  {
    id: "regexp-match",
    title: "RegExp Match (RE2)",
    category: "Date/Time, Text & Crypto",
    description: "Match a safe linear-time RE2 regular expression.",
    code: 'local m = regexp.match("([A-Z]+)-(\\\\d+)", val)\nif m then local code, num = m[1], m[2] end\n',
  },
  {
    id: "regexp-gsub",
    title: "RegExp Replace (RE2)",
    category: "Date/Time, Text & Crypto",
    description: "Replace matches of an RE2 regular expression.",
    code: 'local cleaned = regexp.gsub("\\\\s+", val, " ")\n',
  },
  {
    id: "text-trim-split",
    title: "Trim & Split Text",
    category: "Date/Time, Text & Crypto",
    description: "Trim whitespace and split a string by delimiter.",
    code: 'local parts = text.split(text.trim(val), ",")\n',
  },
  {
    id: "base64-codec",
    title: "Base64 Encode / Decode",
    category: "Date/Time, Text & Crypto",
    description: "Encode or decode Base64 strings.",
    code: "local encoded = base64.encode(val)\nlocal decoded = base64.decode(encoded)\n",
  },
  {
    id: "hash-sha256",
    title: "SHA-256 Digest",
    category: "Date/Time, Text & Crypto",
    description: "Compute a lowercase hex SHA-256 digest.",
    code: "local digest = hash.sha256(val)\n",
  },
  {
    id: "validate-not-empty",
    title: "Validate Non-Empty String",
    category: "Date/Time, Text & Crypto",
    description: "Check that a value contains non-whitespace characters.",
    code: 'if not validate.not_empty(val) then return false end\n',
  },
  {
    id: "template-render",
    title: "Render String Template",
    category: "Date/Time, Text & Crypto",
    description: "Substitute ${key|default} placeholders using a Lua table.",
    code: 'local s = template.render("Hello ${name|world}", { name = "Alice" })\n',
  },
  {
    id: "source-emit-interval",
    title: "Emit Message & Set Poll Interval",
    category: "Date/Time, Text & Crypto",
    description: "Emit an inbound message and dynamically adjust script-source polling delay.",
    code: 'ctx.emit(payload, { source = "lua" })\nctx.set_interval_ms(1000)\n',
    contexts: ["script_source"],
  },
];

const MSG_CONTEXTS: readonly LuaScriptContext[] = ["filter", "transformer", "script_dest", "any"];
const ALL_CTX_CONTEXTS: readonly LuaScriptContext[] = [
  "filter",
  "transformer",
  "response_transformer",
  "preprocess",
  "postprocess",
  "on_deploy",
  "on_undeploy",
  "script_source",
  "script_dest",
  "any",
];

export const LUA_AVAILABLE_VARIABLES: readonly LuaVariableRef[] = [
  { id: "msg", label: "msg", insert: "msg", description: "Parsed message document userdata", contexts: MSG_CONTEXTS },
  {
    id: "msg-to-string",
    label: "msg:to_string()",
    insert: "msg:to_string()",
    description: "Serialized message string",
    contexts: [...MSG_CONTEXTS, "response_transformer"],
  },
  {
    id: "resp-status",
    label: "resp.status",
    insert: "resp.status",
    description: "Response status code/text",
    contexts: ["response_transformer"],
  },
  {
    id: "resp-text",
    label: "resp.text",
    insert: "resp.text",
    description: "Raw response body text",
    contexts: ["response_transformer"],
  },
  {
    id: "raw",
    label: "raw",
    insert: "raw",
    description: "Raw inbound payload string before parsing",
    contexts: ["preprocess"],
  },
  {
    id: "ctx-message-id",
    label: "ctx.message_id",
    insert: "ctx.message_id",
    description: "Unique message identifier",
    contexts: ["filter", "transformer", "response_transformer", "preprocess", "postprocess", "script_dest", "any"],
  },
  {
    id: "ctx-flow-id",
    label: "ctx.flow_id",
    insert: "ctx.flow_id",
    description: "Current flow identifier",
    contexts: ALL_CTX_CONTEXTS,
  },
  {
    id: "ctx-flow-name",
    label: "ctx.flow_name",
    insert: "ctx.flow_name",
    description: "Current flow display name",
    contexts: ALL_CTX_CONTEXTS,
  },
  {
    id: "ctx-connector-name",
    label: "ctx.connector_name",
    insert: "ctx.connector_name",
    description: "Current connector/node identifier",
    contexts: ALL_CTX_CONTEXTS,
  },
  {
    id: "ctx-source-map",
    label: "ctx.source_map",
    insert: 'ctx.source_map:get("key", "")',
    description: "Read-only inbound transport metadata map",
    contexts: ["filter", "transformer", "response_transformer", "preprocess", "postprocess", "script_dest", "any"],
  },
  {
    id: "ctx-flow-map",
    label: "ctx.flow_map",
    insert: 'ctx.flow_map:get("key", "")',
    description: "Per-message flow-scoped map",
    contexts: ["filter", "transformer", "response_transformer", "postprocess", "script_dest", "any"],
  },
  {
    id: "ctx-connector-map",
    label: "ctx.connector_map",
    insert: 'ctx.connector_map:get("key", "")',
    description: "Connector-scoped map",
    contexts: ["filter", "transformer", "response_transformer", "script_dest", "any"],
  },
  {
    id: "ctx-global-flow-map",
    label: "ctx.global_flow_map",
    insert: 'ctx.global_flow_map:get("key", "")',
    description: "Shared in-memory map scoped to this flow",
    contexts: ALL_CTX_CONTEXTS,
  },
  {
    id: "ctx-metadata",
    label: "ctx.metadata",
    insert: 'ctx.metadata:set("col", val)',
    description: "Declared indexed metadata columns",
    contexts: ["filter", "transformer", "response_transformer", "any"],
  },
  {
    id: "ctx-log",
    label: "ctx.log",
    insert: 'ctx.log:info("")',
    description: "Structured logger (debug, info, warn, error)",
    contexts: ALL_CTX_CONTEXTS,
  },
  {
    id: "ctx-cursor",
    label: "ctx.cursor",
    insert: "ctx.cursor",
    description: "Persistent checkpoint cursor table",
    contexts: ["script_source"],
  },
  {
    id: "ctx-emit",
    label: "ctx.emit()",
    insert: 'ctx.emit(payload, { source = "lua" })',
    description: "Emit a message from poll(ctx)",
    contexts: ["script_source"],
  },
  {
    id: "ctx-commit",
    label: "ctx.commit()",
    insert: "ctx.commit(ctx.cursor)",
    description: "Persist checkpoint cursor table",
    contexts: ["script_source"],
  },
  {
    id: "ctx-set-interval",
    label: "ctx.set_interval_ms()",
    insert: "ctx.set_interval_ms(1000)",
    description: "Override next poll delay in ms (10..3600000)",
    contexts: ["script_source"],
  },
];

export const JS_REFERENCE_SNIPPETS: readonly LuaSnippet[] = [
  // Message & HL7 v2
  {
    id: "js-msg-get",
    title: "Read Field (msg.get)",
    category: "Message & HL7 v2",
    description: "Read a field or component value by canonical path.",
    code: 'const val = msg.get("PID.5.1") || "";\n',
  },
  {
    id: "js-msg-set",
    title: "Set Field (msg.set)",
    category: "Message & HL7 v2",
    description: "Set a field or component value on the parsed message.",
    code: 'msg.set("PID.5.1", "DOE");\n',
  },
  {
    id: "js-msg-exists",
    title: "Check Field Exists",
    category: "Message & HL7 v2",
    description: "Check whether a path exists and is non-empty.",
    code: 'if (msg.exists("PID.3.1")) {\n  const mrn = msg.get("PID.3.1");\n}\n',
  },
  {
    id: "js-msg-get-all",
    title: "Read Repeating Fields",
    category: "Message & HL7 v2",
    description: "Read all repeated occurrences at a path as an array.",
    code: 'const items = msg.get_all("OBX.5");\nitems.forEach((v, i) => ctx.log.info(`OBX[${i + 1}]=${v}`));\n',
  },
  {
    id: "js-msg-each",
    title: "Iterate Segments (msg.each)",
    category: "Message & HL7 v2",
    description: "Iterate over repeating segments matching a prefix.",
    code: 'msg.each("OBX", (seg) => {\n  ctx.log.info(seg.path(), seg.get("5") || "");\n});\n',
  },
  {
    id: "js-msg-add-seg",
    title: "Add HL7 Segment",
    category: "Message & HL7 v2",
    description: "Append a new HL7 v2 segment to the message.",
    code: 'msg.add_segment("NTE|1||Added by Joy Connect");\n',
  },
  {
    id: "js-msg-to-string",
    title: "Serialize Message to String",
    category: "Message & HL7 v2",
    description: "Serialize the parsed document to its wire-format string.",
    code: "const rawOut = msg.to_string();\n",
  },
  {
    id: "js-hl7-ack",
    title: "Build HL7 v2 ACK (AA)",
    category: "Message & HL7 v2",
    description: "Generate a positive HL7 v2 application accept ACK.",
    code: 'const ack = hl7.ack(msg, "AA", "Accepted");\nconst ackStr = ack.to_string();\n',
  },
  {
    id: "js-hl7-parse",
    title: "Parse HL7 v2 String",
    category: "Message & HL7 v2",
    description: "Parse a raw HL7 v2 string into a document object.",
    code: "const doc = hl7.parse(rawHl7);\n",
  },
  // Conversions
  {
    id: "js-conv-hl7-xml",
    title: "Convert HL7 v2 to XML",
    category: "Conversions",
    description: "Convert an HL7 v2 document into an XML document.",
    code: "const xmlDoc = convert.hl7_to_xml(msg);\n",
  },
  {
    id: "js-conv-hl7-json",
    title: "Convert HL7 v2 to JSON",
    category: "Conversions",
    description: "Convert an HL7 v2 document into a JSON document.",
    code: "const jsonDoc = convert.hl7_to_json(msg);\n",
  },
  {
    id: "js-json-decode",
    title: "Decode JSON String",
    category: "Conversions",
    description: "Decode a JSON string into a JavaScript value.",
    code: "const obj = json.decode(rawJson);\n",
  },
  {
    id: "js-json-encode",
    title: "Encode Object to JSON",
    category: "Conversions",
    description: "Encode a JavaScript object into a JSON string.",
    code: "const out = json.encode({ id: ctx.message_id, ok: true });\n",
  },
  {
    id: "js-xml-xpath",
    title: "Parse XML & Query XPath",
    category: "Conversions",
    description: "Parse XML text and evaluate an XPath expression.",
    code: 'const doc = xml.parse(rawXml);\nconst matches = xml.xpath(doc, "//Patient/Name");\n',
  },
  // Logging & Alerts
  {
    id: "js-log-info",
    title: "Log an Info Statement",
    category: "Logging & Alerts",
    description: "Emit a structured info log entry.",
    code: 'ctx.log.info("Processed message " + ctx.message_id);\n',
  },
  {
    id: "js-log-warn",
    title: "Log a Warning Statement",
    category: "Logging & Alerts",
    description: "Emit a structured warning log entry.",
    code: 'ctx.log.warn("Unexpected value encountered");\n',
  },
  {
    id: "js-log-error",
    title: "Log an Error Statement",
    category: "Logging & Alerts",
    description: "Emit a structured error log entry.",
    code: 'ctx.log.error("Processing failed: " + err);\n',
  },
  // Maps, State & Lookups
  {
    id: "js-map-flow",
    title: "Flow Map Get / Set",
    category: "Maps, State & Lookups",
    description: "Read and write per-message flow map variables.",
    code: 'const val = ctx.flow_map.get("key", "");\nctx.flow_map.set("key", val);\n',
  },
  {
    id: "js-map-source",
    title: "Read Source Map",
    category: "Maps, State & Lookups",
    description: "Read an immutable entry from the inbound source map.",
    code: 'const src = ctx.source_map.get("remote_addr", "");\n',
  },
  {
    id: "js-map-connector",
    title: "Connector Map Get / Set",
    category: "Maps, State & Lookups",
    description: "Read and write connector-scoped map variables.",
    code: 'const val = ctx.connector_map.get("key", "");\nctx.connector_map.set("key", val);\n',
  },
  {
    id: "js-map-global-flow",
    title: "Global Flow Map Get / Set",
    category: "Maps, State & Lookups",
    description: "Share in-memory state across messages in this flow.",
    code: 'const count = ctx.global_flow_map.get("count", 0);\nctx.global_flow_map.set("count", count + 1);\n',
  },
  {
    id: "js-metadata-set",
    title: "Set Metadata Column",
    category: "Maps, State & Lookups",
    description: "Populate a declared indexed metadata column for search.",
    code: 'ctx.metadata.set("patient_id", msg.get("PID.3.1") || "");\n',
  },
  {
    id: "js-lookup-get",
    title: "Lookup Table Value",
    category: "Maps, State & Lookups",
    description: "Query a read-only code mapping lookup table.",
    code: 'const mapped = lookup.get("codes", key, "UNKNOWN");\n',
  },
  // Date/Time, Text & Crypto
  {
    id: "js-time-now",
    title: "Current UTC ISO Time",
    category: "Date/Time, Text & Crypto",
    description: "Get the current UTC timestamp formatted as ISO 8601.",
    code: 'const ts = time.now().format("%Y-%m-%dT%H:%M:%SZ");\n',
  },
  {
    id: "js-uuid-v4",
    title: "Generate UUID v4",
    category: "Date/Time, Text & Crypto",
    description: "Generate a random RFC 4122 UUID v4.",
    code: "const id = uuid.v4();\n",
  },
  {
    id: "js-regexp-test",
    title: "RegExp Test (RE2)",
    category: "Date/Time, Text & Crypto",
    description: "Test a safe linear-time RE2 regular expression.",
    code: 'if (regexp.test("^(A01|A04)$", val)) {\n  return true;\n}\n',
  },
  {
    id: "js-regexp-gsub",
    title: "RegExp Replace (RE2)",
    category: "Date/Time, Text & Crypto",
    description: "Replace matches of an RE2 regular expression.",
    code: 'const cleaned = regexp.gsub("\\\\s+", val, " ");\n',
  },
  {
    id: "js-base64-codec",
    title: "Base64 Encode / Decode",
    category: "Date/Time, Text & Crypto",
    description: "Encode or decode Base64 strings.",
    code: "const encoded = base64.encode(val);\nconst decoded = base64.decode(encoded);\n",
  },
  {
    id: "js-hash-sha256",
    title: "SHA-256 Digest",
    category: "Date/Time, Text & Crypto",
    description: "Compute a lowercase hex SHA-256 digest.",
    code: "const digest = hash.sha256(val);\n",
  },
  {
    id: "js-template-render",
    title: "Render String Template",
    category: "Date/Time, Text & Crypto",
    description: "Substitute ${key|default} placeholders using an object.",
    code: 'const s = template.render("Hello ${name|world}", { name: "Alice" });\n',
  },
  {
    id: "js-source-emit-interval",
    title: "Emit Message & Set Poll Interval",
    category: "Date/Time, Text & Crypto",
    description: "Emit an inbound message and dynamically adjust script-source polling delay.",
    code: 'ctx.emit(payload, { source: "js" });\nctx.set_interval_ms(1000);\n',
    contexts: ["script_source"],
  },
];

export const JS_AVAILABLE_VARIABLES: readonly LuaVariableRef[] = [
  { id: "js-msg", label: "msg", insert: "msg", description: "Parsed message document object", contexts: MSG_CONTEXTS },
  {
    id: "js-msg-to-string",
    label: "msg.to_string()",
    insert: "msg.to_string()",
    description: "Serialized message string",
    contexts: [...MSG_CONTEXTS, "response_transformer"],
  },
  {
    id: "js-resp-status",
    label: "resp.status",
    insert: "resp.status",
    description: "Response status code/text",
    contexts: ["response_transformer"],
  },
  {
    id: "js-resp-text",
    label: "resp.text",
    insert: "resp.text",
    description: "Raw response body text",
    contexts: ["response_transformer"],
  },
  {
    id: "js-raw",
    label: "raw",
    insert: "raw",
    description: "Raw inbound payload string before parsing",
    contexts: ["preprocess"],
  },
  {
    id: "js-ctx-message-id",
    label: "ctx.message_id",
    insert: "ctx.message_id",
    description: "Unique message identifier",
    contexts: ["filter", "transformer", "response_transformer", "preprocess", "postprocess", "script_dest", "any"],
  },
  {
    id: "js-ctx-flow-id",
    label: "ctx.flow_id",
    insert: "ctx.flow_id",
    description: "Current flow identifier",
    contexts: ALL_CTX_CONTEXTS,
  },
  {
    id: "js-ctx-flow-name",
    label: "ctx.flow_name",
    insert: "ctx.flow_name",
    description: "Current flow display name",
    contexts: ALL_CTX_CONTEXTS,
  },
  {
    id: "js-ctx-connector-name",
    label: "ctx.connector_name",
    insert: "ctx.connector_name",
    description: "Current connector/node identifier",
    contexts: ALL_CTX_CONTEXTS,
  },
  {
    id: "js-ctx-source-map",
    label: "ctx.source_map",
    insert: 'ctx.source_map.get("key", "")',
    description: "Read-only inbound transport metadata map",
    contexts: [
      "filter",
      "transformer",
      "response_transformer",
      "preprocess",
      "postprocess",
      "script_dest",
      "any",
    ],
  },
  {
    id: "js-ctx-flow-map",
    label: "ctx.flow_map",
    insert: 'ctx.flow_map.get("key", "")',
    description: "Per-message flow-scoped map",
    contexts: ["filter", "transformer", "response_transformer", "postprocess", "script_dest", "any"],
  },
  {
    id: "js-ctx-connector-map",
    label: "ctx.connector_map",
    insert: 'ctx.connector_map.get("key", "")',
    description: "Connector-scoped map",
    contexts: ["filter", "transformer", "response_transformer", "script_dest", "any"],
  },
  {
    id: "js-ctx-global-flow-map",
    label: "ctx.global_flow_map",
    insert: 'ctx.global_flow_map.get("key", "")',
    description: "Shared in-memory map scoped to this flow",
    contexts: ALL_CTX_CONTEXTS,
  },
  {
    id: "js-ctx-metadata",
    label: "ctx.metadata",
    insert: 'ctx.metadata.set("col", val)',
    description: "Declared indexed metadata columns",
    contexts: ["filter", "transformer", "response_transformer", "any"],
  },
  {
    id: "js-ctx-log",
    label: "ctx.log",
    insert: 'ctx.log.info("")',
    description: "Structured logger (debug, info, warn, error)",
    contexts: ALL_CTX_CONTEXTS,
  },
  {
    id: "js-ctx-cursor",
    label: "ctx.cursor",
    insert: "ctx.cursor",
    description: "Persistent checkpoint cursor object",
    contexts: ["script_source"],
  },
  {
    id: "js-ctx-emit",
    label: "ctx.emit()",
    insert: 'ctx.emit(payload, { source: "js" })',
    description: "Emit a message from poll(ctx)",
    contexts: ["script_source"],
  },
  {
    id: "js-ctx-commit",
    label: "ctx.commit()",
    insert: "ctx.commit(ctx.cursor)",
    description: "Persist checkpoint cursor object",
    contexts: ["script_source"],
  },
  {
    id: "js-ctx-set-interval",
    label: "ctx.set_interval_ms()",
    insert: "ctx.set_interval_ms(1000)",
    description: "Override next poll delay in ms (10..3600000)",
    contexts: ["script_source"],
  },
];

export function filterSnippets(
  category: string,
  query: string,
  language: ScriptEditorLanguage = "lua",
): readonly LuaSnippet[] {
  const source = language === "js" ? JS_REFERENCE_SNIPPETS : LUA_REFERENCE_SNIPPETS;
  const cat = category.trim();
  const q = query.trim().toLowerCase();
  return source.filter((s) => {
    if (cat && cat !== "All" && s.category !== cat) return false;
    if (!q) return true;
    return (
      s.title.toLowerCase().includes(q) ||
      s.category.toLowerCase().includes(q) ||
      s.description.toLowerCase().includes(q) ||
      s.code.toLowerCase().includes(q)
    );
  });
}

export function filterLuaSnippets(category: string, query: string): readonly LuaSnippet[] {
  return filterSnippets(category, query, "lua");
}

export function variablesForContext(
  ctx: LuaScriptContext | string,
  language: ScriptEditorLanguage = "lua",
): readonly LuaVariableRef[] {
  const source = language === "js" ? JS_AVAILABLE_VARIABLES : LUA_AVAILABLE_VARIABLES;
  const normalized = (ctx || "any").trim() as LuaScriptContext;
  if (normalized === "any") {
    return source.filter((v) => v.contexts.includes("any"));
  }
  return source.filter((v) => v.contexts.includes(normalized));
}
