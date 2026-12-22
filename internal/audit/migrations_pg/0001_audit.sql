-- SPDX-License-Identifier: MPL-2.0
-- Audit database schema v1 for PostgreSQL (docs/spec/api.md §9.2, SPEC §16.1.6).
-- +goose Up

CREATE TABLE IF NOT EXISTS audit_events (
    id               BIGINT PRIMARY KEY,
    ts_ns            BIGINT NOT NULL,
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
    prev_hash        BYTEA NOT NULL,
    hash             BYTEA NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(ts_ns);
CREATE INDEX IF NOT EXISTS idx_audit_action_ts ON audit_events(action, ts_ns);
CREATE INDEX IF NOT EXISTS idx_audit_flow_ts ON audit_events(flow_id, ts_ns);

CREATE TABLE IF NOT EXISTS audit_checkpoints (
    id                BIGSERIAL PRIMARY KEY,
    created_at_ns     BIGINT NOT NULL,
    up_to_event_id    BIGINT NOT NULL,
    last_deleted_hash BYTEA NOT NULL,
    deleted_count     BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_retention_gate (
    allow_delete BIGINT PRIMARY KEY CHECK (allow_delete = 1)
);

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION audit_no_update_fn() RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'audit_events is append-only';
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd

DROP TRIGGER IF EXISTS trg_audit_no_update ON audit_events;
CREATE TRIGGER trg_audit_no_update
BEFORE UPDATE ON audit_events
FOR EACH ROW EXECUTE FUNCTION audit_no_update_fn();

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION audit_no_delete_fn() RETURNS TRIGGER AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM audit_retention_gate WHERE allow_delete = 1) THEN
        RAISE EXCEPTION 'audit_events is append-only';
    END IF;
    RETURN OLD;
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd

DROP TRIGGER IF EXISTS trg_audit_no_delete ON audit_events;
CREATE TRIGGER trg_audit_no_delete
BEFORE DELETE ON audit_events
FOR EACH ROW EXECUTE FUNCTION audit_no_delete_fn();
