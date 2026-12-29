-- SPDX-License-Identifier: MPL-2.0
-- Persist deployed flow revisions across engine restarts.
-- +goose Up

CREATE TABLE IF NOT EXISTS flow_deployments (
    flow_id        TEXT PRIMARY KEY REFERENCES flows(id) ON DELETE CASCADE,
    revision       INTEGER NOT NULL,
    deployed_at_ns INTEGER NOT NULL
);
