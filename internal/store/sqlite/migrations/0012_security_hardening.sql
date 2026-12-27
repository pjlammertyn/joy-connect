-- SPDX-License-Identifier: MPL-2.0
-- Security hardening columns for sessions, MFA pending enrollment, grants, approvals, and cluster SSE events.
-- +goose Up

ALTER TABLE sessions ADD COLUMN handle_id TEXT NOT NULL DEFAULT '';
ALTER TABLE sessions ADD COLUMN token_hash TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_sessions_handle_id ON sessions(handle_id);
CREATE INDEX IF NOT EXISTS idx_sessions_token_hash ON sessions(token_hash);

ALTER TABLE users ADD COLUMN mfa_pending_secret_enc BLOB;

ALTER TABLE connection_grants ADD COLUMN requested_by TEXT NOT NULL DEFAULT '';

ALTER TABLE approval_requests ADD COLUMN payload_sha256 TEXT NOT NULL DEFAULT '';
ALTER TABLE approval_requests ADD COLUMN consumed_at_ns INTEGER NOT NULL DEFAULT 0;

ALTER TABLE cluster_events ADD COLUMN owner_principal_id TEXT NOT NULL DEFAULT '';
ALTER TABLE cluster_events ADD COLUMN required_perm TEXT NOT NULL DEFAULT '';
ALTER TABLE cluster_events ADD COLUMN resource_kind TEXT NOT NULL DEFAULT '';
ALTER TABLE cluster_events ADD COLUMN flow_tags_json TEXT NOT NULL DEFAULT '';
ALTER TABLE cluster_events ADD COLUMN flow_group TEXT NOT NULL DEFAULT '';
