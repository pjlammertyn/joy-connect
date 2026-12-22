-- +goose Up
CREATE TABLE IF NOT EXISTS flow_sequences (
    flow_id TEXT PRIMARY KEY,
    next_message_id INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS flow_stats (
    flow_id TEXT PRIMARY KEY,
    received INTEGER NOT NULL DEFAULT 0,
    filtered INTEGER NOT NULL DEFAULT 0,
    transformed INTEGER NOT NULL DEFAULT 0,
    queued INTEGER NOT NULL DEFAULT 0,
    sent INTEGER NOT NULL DEFAULT 0,
    errored INTEGER NOT NULL DEFAULT 0,
    updated_at_ns INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS live_messages (
    flow_id TEXT NOT NULL,
    message_id INTEGER NOT NULL,
    received_at_ns INTEGER NOT NULL,
    message_type TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    error_summary TEXT NOT NULL DEFAULT '',
    source_node_id TEXT NOT NULL,
    processed INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY(flow_id, message_id)
);

CREATE INDEX IF NOT EXISTS idx_live_messages_flow_status_id
    ON live_messages(flow_id, status, message_id DESC);

CREATE TABLE IF NOT EXISTS live_node_messages (
    flow_id TEXT NOT NULL,
    message_id INTEGER NOT NULL,
    node_id TEXT NOT NULL,
    node_kind TEXT NOT NULL,
    node_seq INTEGER NOT NULL,
    status TEXT NOT NULL,
    queue_state TEXT,
    lease_until_ns INTEGER,
    lease_token TEXT,
    next_attempt_at_ns INTEGER,
    send_attempts INTEGER NOT NULL DEFAULT 0,
    error_text TEXT NOT NULL DEFAULT '',
    error_trace TEXT NOT NULL DEFAULT '',
    resolved INTEGER NOT NULL DEFAULT 0,
    updated_at_ns INTEGER NOT NULL,
    PRIMARY KEY(flow_id, message_id, node_id)
);

CREATE INDEX IF NOT EXISTS idx_live_node_queue_ready
    ON live_node_messages(flow_id, node_id, queue_state, next_attempt_at_ns, message_id);

CREATE TABLE IF NOT EXISTS live_content (
    flow_id TEXT NOT NULL,
    message_id INTEGER NOT NULL,
    node_id TEXT NOT NULL,
    stage TEXT NOT NULL,
    data_type TEXT NOT NULL,
    payload BLOB NOT NULL,
    PRIMARY KEY(flow_id, message_id, node_id, stage)
);

CREATE TABLE IF NOT EXISTS live_maps (
    flow_id TEXT NOT NULL,
    message_id INTEGER NOT NULL,
    node_id TEXT NOT NULL,
    map_kind TEXT NOT NULL,
    data_json TEXT NOT NULL,
    PRIMARY KEY(flow_id, message_id, node_id, map_kind)
);

CREATE TABLE IF NOT EXISTS live_metadata (
    flow_id TEXT NOT NULL,
    message_id INTEGER NOT NULL,
    node_id TEXT NOT NULL,
    col_name TEXT NOT NULL,
    col_value TEXT NOT NULL,
    PRIMARY KEY(flow_id, message_id, node_id, col_name)
);

CREATE INDEX IF NOT EXISTS idx_live_metadata_search
    ON live_metadata(flow_id, col_name, col_value);

CREATE TABLE IF NOT EXISTS libraries (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    draft_code TEXT NOT NULL DEFAULT '',
    draft_version INTEGER NOT NULL DEFAULT 1,
    published_version INTEGER NOT NULL DEFAULT 0,
    published_code TEXT NOT NULL DEFAULT '',
    published_hash TEXT NOT NULL DEFAULT '',
    updated_at_ns INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS lookup_tables (
    name TEXT PRIMARY KEY,
    description TEXT NOT NULL DEFAULT '',
    entries_json TEXT NOT NULL DEFAULT '{}',
    updated_at_ns INTEGER NOT NULL
);

-- +goose Down
DROP TABLE IF EXISTS lookup_tables;
DROP TABLE IF EXISTS libraries;
DROP TABLE IF EXISTS live_metadata;
DROP TABLE IF EXISTS live_maps;
DROP TABLE IF EXISTS live_content;
DROP TABLE IF EXISTS live_node_messages;
DROP TABLE IF EXISTS live_messages;
DROP TABLE IF EXISTS flow_stats;
DROP TABLE IF EXISTS flow_sequences;
