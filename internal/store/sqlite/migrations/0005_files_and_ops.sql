-- +goose Up
CREATE TABLE file_seen (
    flow_id      TEXT    NOT NULL,
    node_id      TEXT    NOT NULL,
    path         TEXT    NOT NULL,
    size         INTEGER NOT NULL,
    mtime_ns     INTEGER NOT NULL,
    etag         TEXT    NOT NULL DEFAULT '',
    first_seen   INTEGER NOT NULL,
    completed_at INTEGER NOT NULL DEFAULT 0,
    status       TEXT    NOT NULL DEFAULT 'ingesting', -- 'ingesting' | 'done' | 'error'
    error_text   TEXT    NOT NULL DEFAULT '',
    PRIMARY KEY (flow_id, node_id, path, size, mtime_ns)
) WITHOUT ROWID;

CREATE INDEX idx_file_seen_cleanup ON file_seen (flow_id, node_id, first_seen);

CREATE TABLE approval_requests (
    id            TEXT    PRIMARY KEY,
    action        TEXT    NOT NULL,
    resource_kind TEXT    NOT NULL DEFAULT 'global',
    resource_id   TEXT    NOT NULL DEFAULT '',
    payload_json  TEXT    NOT NULL DEFAULT '{}',
    reason        TEXT    NOT NULL DEFAULT '',
    status        TEXT    NOT NULL DEFAULT 'pending', -- 'pending' | 'approved' | 'rejected' | 'expired'
    requested_by  TEXT    NOT NULL,
    decided_by    TEXT    NOT NULL DEFAULT '',
    decision_note TEXT    NOT NULL DEFAULT '',
    created_at    INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL,
    decided_at    INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX idx_approval_requests_status ON approval_requests (status, created_at);

CREATE TABLE alert_rules (
    id               TEXT    PRIMARY KEY,
    name             TEXT    NOT NULL UNIQUE,
    flow_id          TEXT    NOT NULL DEFAULT '',
    condition_type   TEXT    NOT NULL, -- 'error_count' | 'queue_depth' | 'flow_degraded' | 'storage_bytes'
    threshold        INTEGER NOT NULL DEFAULT 1,
    window_seconds   INTEGER NOT NULL DEFAULT 300,
    cooldown_seconds INTEGER NOT NULL DEFAULT 300,
    severity         TEXT    NOT NULL DEFAULT 'warning', -- 'info' | 'warning' | 'critical'
    webhook_url      TEXT    NOT NULL DEFAULT '',
    enabled          INTEGER NOT NULL DEFAULT 1,
    created_by       TEXT    NOT NULL DEFAULT '',
    created_at       INTEGER NOT NULL,
    updated_at       INTEGER NOT NULL
);

CREATE TABLE alert_events (
    id          TEXT    PRIMARY KEY,
    rule_id     TEXT    NOT NULL REFERENCES alert_rules(id) ON DELETE CASCADE,
    rule_name   TEXT    NOT NULL,
    flow_id     TEXT    NOT NULL DEFAULT '',
    severity    TEXT    NOT NULL,
    message     TEXT    NOT NULL,
    value       INTEGER NOT NULL DEFAULT 0,
    status      TEXT    NOT NULL DEFAULT 'open', -- 'open' | 'acked'
    acked_by    TEXT    NOT NULL DEFAULT '',
    acked_at    INTEGER NOT NULL DEFAULT 0,
    fired_at    INTEGER NOT NULL
);

CREATE INDEX idx_alert_events_rule_time ON alert_events (rule_id, fired_at);
CREATE INDEX idx_alert_events_status ON alert_events (status, fired_at);
