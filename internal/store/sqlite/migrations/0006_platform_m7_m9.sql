-- SPDX-License-Identifier: MPL-2.0
-- +goose Up

ALTER TABLE connection_profiles ADD COLUMN description TEXT NOT NULL DEFAULT '';
ALTER TABLE connection_profiles ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1;
ALTER TABLE connection_profiles ADD COLUMN updated_by TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS blobs (
    sha256        TEXT PRIMARY KEY,
    size_bytes    INTEGER NOT NULL,
    media_type    TEXT NOT NULL DEFAULT 'application/octet-stream',
    enc_key_id    INTEGER NOT NULL DEFAULT 0,
    created_at_ns INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS blob_refs (
    sha256        TEXT NOT NULL REFERENCES blobs(sha256) ON DELETE CASCADE,
    owner_kind    TEXT NOT NULL,
    owner_id      TEXT NOT NULL,
    created_at_ns INTEGER NOT NULL,
    PRIMARY KEY (sha256, owner_kind, owner_id)
);
CREATE INDEX IF NOT EXISTS idx_blob_refs_owner ON blob_refs(owner_kind, owner_id);

CREATE TABLE IF NOT EXISTS connection_grants (
    id                TEXT PRIMARY KEY,
    flow_id           TEXT NOT NULL REFERENCES flows(id) ON DELETE CASCADE,
    profile_name      TEXT NOT NULL REFERENCES connection_profiles(name) ON DELETE CASCADE,
    capabilities_json TEXT NOT NULL DEFAULT '[]',
    approved_by       TEXT NOT NULL DEFAULT '',
    created_at_ns     INTEGER NOT NULL,
    UNIQUE (flow_id, profile_name)
);
CREATE INDEX IF NOT EXISTS idx_connection_grants_flow ON connection_grants(flow_id);

CREATE TABLE IF NOT EXISTS script_checkpoints (
    flow_id       TEXT NOT NULL REFERENCES flows(id) ON DELETE CASCADE,
    node_id       TEXT NOT NULL,
    cursor_json   TEXT NOT NULL DEFAULT '{}',
    updated_at_ns INTEGER NOT NULL,
    PRIMARY KEY (flow_id, node_id)
);

CREATE TABLE IF NOT EXISTS flow_kv (
    scope_kind    TEXT NOT NULL,
    scope_id      TEXT NOT NULL,
    k             TEXT NOT NULL,
    v_json        TEXT NOT NULL,
    expires_at_ns INTEGER NOT NULL DEFAULT 0,
    updated_at_ns INTEGER NOT NULL,
    PRIMARY KEY (scope_kind, scope_id, k)
);
CREATE INDEX IF NOT EXISTS idx_flow_kv_expires ON flow_kv(expires_at_ns) WHERE expires_at_ns > 0;

CREATE TABLE IF NOT EXISTS flow_handoff_dedup (
    target_flow_id    TEXT NOT NULL REFERENCES flows(id) ON DELETE CASCADE,
    idempotency_key   TEXT NOT NULL,
    target_message_id INTEGER NOT NULL,
    created_at_ns     INTEGER NOT NULL,
    PRIMARY KEY (target_flow_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS library_versions (
    id            TEXT PRIMARY KEY,
    library_id    TEXT NOT NULL DEFAULT '',
    name          TEXT NOT NULL,
    kind          TEXT NOT NULL DEFAULT 'module',
    version       TEXT NOT NULL,
    code          TEXT NOT NULL,
    test_code     TEXT NOT NULL DEFAULT '',
    doc           TEXT NOT NULL DEFAULT '',
    published     INTEGER NOT NULL DEFAULT 0,
    sha256        TEXT NOT NULL DEFAULT '',
    created_at_ns INTEGER NOT NULL,
    created_by    TEXT NOT NULL DEFAULT '',
    UNIQUE (name, version)
);
CREATE INDEX IF NOT EXISTS idx_library_versions_name ON library_versions(name, published);

CREATE TABLE IF NOT EXISTS dicom_move_jobs (
    id             TEXT PRIMARY KEY,
    flow_id        TEXT NOT NULL REFERENCES flows(id) ON DELETE CASCADE,
    study_uid      TEXT NOT NULL,
    series_uid     TEXT NOT NULL DEFAULT '',
    sop_uid        TEXT NOT NULL DEFAULT '',
    destination_ae TEXT NOT NULL,
    status         TEXT NOT NULL DEFAULT 'pending',
    expected_count INTEGER NOT NULL DEFAULT 0,
    received_count INTEGER NOT NULL DEFAULT 0,
    created_at_ns  INTEGER NOT NULL,
    updated_at_ns  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dicom_move_jobs_flow_status ON dicom_move_jobs(flow_id, status);
