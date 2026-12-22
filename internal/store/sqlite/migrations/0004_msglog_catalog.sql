-- +goose Up
CREATE TABLE IF NOT EXISTS flow_schema_fields (
    flow_id TEXT NOT NULL,
    field_name TEXT NOT NULL,
    field_type TEXT NOT NULL,
    indexed INTEGER NOT NULL DEFAULT 1,
    case_insensitive INTEGER NOT NULL DEFAULT 0,
    sensitive INTEGER NOT NULL DEFAULT 0,
    active INTEGER NOT NULL DEFAULT 1,
    added_at_ns INTEGER NOT NULL,
    PRIMARY KEY(flow_id, field_name)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS parquet_files (
    file_id TEXT PRIMARY KEY,
    flow_id TEXT NOT NULL,
    file_path TEXT NOT NULL,
    schema_version INTEGER NOT NULL,
    min_ts INTEGER NOT NULL,
    max_ts INTEGER NOT NULL,
    max_completed_ts INTEGER NOT NULL,
    row_count INTEGER NOT NULL,
    message_count INTEGER NOT NULL,
    min_message_id INTEGER NOT NULL,
    max_message_id INTEGER NOT NULL,
    file_size_bytes INTEGER NOT NULL,
    status_mask INTEGER NOT NULL,
    has_errors INTEGER NOT NULL,
    enc_key_id INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL DEFAULT 'active',
    obsolete_at INTEGER,
    replaced_by TEXT,
    created_at INTEGER NOT NULL,
    format_version INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_pf_flow_time
    ON parquet_files(flow_id, state, min_ts, max_ts);

CREATE INDEX IF NOT EXISTS idx_pf_flow_msg
    ON parquet_files(flow_id, state, min_message_id, max_message_id);

CREATE TABLE IF NOT EXISTS parquet_file_fields (
    file_id TEXT NOT NULL REFERENCES parquet_files(file_id) ON DELETE CASCADE,
    field_name TEXT NOT NULL,
    null_count INTEGER NOT NULL,
    distinct_est INTEGER,
    min_i INTEGER,
    max_i INTEGER,
    min_f REAL,
    max_f REAL,
    min_s BLOB,
    max_s BLOB,
    bloom BLOB,
    bloom_k INTEGER,
    bloom_bits INTEGER,
    PRIMARY KEY(file_id, field_name)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS parquet_file_trigrams (
    file_id TEXT NOT NULL REFERENCES parquet_files(file_id) ON DELETE CASCADE,
    stage TEXT NOT NULL,
    trigram_count INTEGER NOT NULL,
    bloom BLOB,
    bloom_k INTEGER,
    bloom_bits INTEGER,
    PRIMARY KEY(file_id, stage)
) WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS message_tombstones (
    flow_id TEXT NOT NULL,
    message_id INTEGER NOT NULL,
    node_id TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    PRIMARY KEY(flow_id, message_id, node_id)
) WITHOUT ROWID;

-- +goose Down
SELECT 1;
