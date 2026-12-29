-- SPDX-License-Identifier: MPL-2.0
-- Covering indexes for time-ordered live message search and status filtering.
-- +goose Up

CREATE INDEX IF NOT EXISTS idx_live_messages_flow_ts_id
    ON live_messages(flow_id, received_at_ns DESC, message_id DESC);

CREATE INDEX IF NOT EXISTS idx_live_node_messages_flow_status_msg
    ON live_node_messages(flow_id, status, message_id DESC);
