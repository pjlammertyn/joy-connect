-- SPDX-License-Identifier: MPL-2.0
-- Per-entity FIFO ordering keys & pause-on-poison tracking (SPEC §16.1.7).
-- +goose Up

ALTER TABLE live_node_messages ADD COLUMN ordering_key TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_live_node_ordering
  ON live_node_messages(flow_id, node_id, ordering_key, message_id);

CREATE TABLE IF NOT EXISTS live_ordering_paused_keys (
  flow_id      TEXT NOT NULL,
  node_id      TEXT NOT NULL,
  ordering_key TEXT NOT NULL,
  message_id   INTEGER NOT NULL,
  reason       TEXT NOT NULL DEFAULT '',
  paused_at_ns INTEGER NOT NULL,
  PRIMARY KEY (flow_id, node_id, ordering_key)
);
