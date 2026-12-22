-- SPDX-License-Identifier: MPL-2.0
-- Audit database schema v1 (docs/spec/api.md §9.2).
-- +goose Up

CREATE TABLE IF NOT EXISTS audit_events (
    id               INTEGER PRIMARY KEY,
    ts_ns            INTEGER NOT NULL,
    actor_type       TEXT NOT NULL,
    actor_id         TEXT NOT NULL,
    actor_name       TEXT NOT NULL,
    ip               TEXT NOT NULL DEFAULT '',
    user_agent_class TEXT NOT NULL DEFAULT '',
    request_id       TEXT NOT NULL DEFAULT '',
    action           TEXT NOT NULL,
    target_type      TEXT NOT NULL,
    target_id        TEXT NOT NULL DEFAULT '',
    flow_id          TEXT NOT NULL DEFAULT '',
    outcome          TEXT NOT NULL CHECK (outcome IN ('success', 'denied', 'error')),
    reason           TEXT NOT NULL DEFAULT '',
    detail_json      TEXT NOT NULL DEFAULT '{}',
    prev_hash        BLOB NOT NULL,
    hash             BLOB NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(ts_ns);
CREATE INDEX IF NOT EXISTS idx_audit_action_ts ON audit_events(action, ts_ns);
CREATE INDEX IF NOT EXISTS idx_audit_flow_ts ON audit_events(flow_id, ts_ns);

CREATE TABLE IF NOT EXISTS audit_checkpoints (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at_ns     INTEGER NOT NULL,
    up_to_event_id    INTEGER NOT NULL,
    last_deleted_hash BLOB NOT NULL,
    deleted_count     INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_retention_gate (
    allow_delete INTEGER PRIMARY KEY CHECK (allow_delete = 1)
);

-- +goose StatementBegin
CREATE TRIGGER IF NOT EXISTS trg_audit_no_update
BEFORE UPDATE ON audit_events
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only');
END;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE TRIGGER IF NOT EXISTS trg_audit_no_delete
BEFORE DELETE ON audit_events
WHEN NOT EXISTS (SELECT 1 FROM audit_retention_gate WHERE allow_delete = 1)
BEGIN
    SELECT RAISE(ABORT, 'audit_events is append-only');
END;
-- +goose StatementEnd
