-- SPDX-License-Identifier: MPL-2.0
-- Auth MFA, recovery codes, principal type, and bootstrap tokens (WP0.7).
-- +goose Up

ALTER TABLE users ADD COLUMN principal_type TEXT NOT NULL DEFAULT 'user';
ALTER TABLE users ADD COLUMN mfa_totp_last_step INTEGER NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS user_recovery_codes (
    id            TEXT PRIMARY KEY,
    user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash     TEXT NOT NULL,
    used_at_ns    INTEGER NOT NULL DEFAULT 0,
    created_at_ns INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_user_recovery_codes_user ON user_recovery_codes(user_id);

CREATE TABLE IF NOT EXISTS bootstrap_tokens (
    token_hash    BLOB PRIMARY KEY,
    expires_at_ns INTEGER NOT NULL,
    used_at_ns    INTEGER NOT NULL DEFAULT 0,
    created_at_ns INTEGER NOT NULL
);
