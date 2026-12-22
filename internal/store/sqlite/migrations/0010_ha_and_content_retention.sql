-- SPDX-License-Identifier: MPL-2.0
-- Two-tier content-only retention catalog tracking (§16.1.10) and PostgreSQL HA cluster tables (§16.1.6).
-- +goose Up

ALTER TABLE parquet_files ADD COLUMN content_purged INTEGER NOT NULL DEFAULT 0;
ALTER TABLE parquet_files ADD COLUMN content_purged_at INTEGER NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS cluster_leases (
    lease_name    TEXT PRIMARY KEY,
    holder_id     TEXT NOT NULL,
    fencing_token INTEGER NOT NULL DEFAULT 1,
    acquired_at_ns INTEGER NOT NULL,
    renewed_at_ns  INTEGER NOT NULL,
    expires_at_ns  INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_cluster_leases_expires ON cluster_leases(expires_at_ns);

CREATE TABLE IF NOT EXISTS cluster_nodes (
    node_id           TEXT PRIMARY KEY,
    advertise_url     TEXT NOT NULL DEFAULT '',
    status            TEXT NOT NULL DEFAULT 'ready',
    version           TEXT NOT NULL DEFAULT '',
    metrics_json      TEXT NOT NULL DEFAULT '{}',
    started_at_ns     INTEGER NOT NULL,
    last_heartbeat_ns INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS cluster_events (
    seq            INTEGER PRIMARY KEY AUTOINCREMENT,
    origin_node_id TEXT NOT NULL,
    topic          TEXT NOT NULL,
    event_type     TEXT NOT NULL,
    flow_id        TEXT NOT NULL DEFAULT '',
    payload_json   TEXT NOT NULL,
    created_at_ns  INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_cluster_events_created ON cluster_events(created_at_ns);
