-- SPDX-License-Identifier: MPL-2.0
-- WebAuthn / FIDO2 credentials and session step-up timestamp (SPEC §16.1.1).
-- +goose Up

CREATE TABLE IF NOT EXISTS user_webauthn_credentials (
    id                TEXT PRIMARY KEY,
    user_id           TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name              TEXT NOT NULL DEFAULT '',
    credential_id     BLOB NOT NULL UNIQUE,
    public_key_cose   BLOB NOT NULL,
    attestation_type  TEXT NOT NULL DEFAULT '',
    aaguid            BLOB NOT NULL,
    sign_count        INTEGER NOT NULL DEFAULT 0,
    transports_json   TEXT NOT NULL DEFAULT '[]',
    backup_eligible   INTEGER NOT NULL DEFAULT 0,
    backup_state      INTEGER NOT NULL DEFAULT 0,
    discoverable      INTEGER NOT NULL DEFAULT 0,
    clone_warning     INTEGER NOT NULL DEFAULT 0,
    created_at_ns     INTEGER NOT NULL,
    last_used_at_ns   INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_user_webauthn_user ON user_webauthn_credentials(user_id);

ALTER TABLE sessions ADD COLUMN step_up_at_ns INTEGER NOT NULL DEFAULT 0;
