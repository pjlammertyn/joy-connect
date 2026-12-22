-- SPDX-License-Identifier: MPL-2.0
-- Control-plane schema v1 (docs/plan/m0-g0.md WP0.4; no message tables yet).
-- +goose Up

CREATE TABLE IF NOT EXISTS users (
    id                   TEXT PRIMARY KEY,
    username             TEXT NOT NULL UNIQUE,
    auth_source          TEXT NOT NULL DEFAULT 'local',
    external_id          TEXT NOT NULL DEFAULT '',
    password_hash        TEXT NOT NULL DEFAULT '',
    status               TEXT NOT NULL DEFAULT 'active',
    must_change_password INTEGER NOT NULL DEFAULT 0,
    mfa_enabled          INTEGER NOT NULL DEFAULT 0,
    mfa_secret_enc       BLOB,
    failed_attempts      INTEGER NOT NULL DEFAULT 0,
    locked_until_ns      INTEGER NOT NULL DEFAULT 0,
    created_at_ns        INTEGER NOT NULL,
    updated_at_ns        INTEGER NOT NULL,
    last_login_ns        INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS roles (
    name             TEXT PRIMARY KEY,
    description      TEXT NOT NULL DEFAULT '',
    built_in         INTEGER NOT NULL DEFAULT 0,
    permissions_json TEXT NOT NULL,
    revision         INTEGER NOT NULL DEFAULT 1,
    created_at_ns    INTEGER NOT NULL,
    updated_at_ns    INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS role_bindings (
    id            TEXT PRIMARY KEY,
    principal_id  TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_name     TEXT NOT NULL REFERENCES roles(name) ON DELETE CASCADE,
    scope_kind    TEXT NOT NULL,
    scope_value   TEXT NOT NULL DEFAULT '',
    created_at_ns INTEGER NOT NULL,
    created_by    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_role_bindings_principal ON role_bindings(principal_id);

CREATE TABLE IF NOT EXISTS sessions (
    id            TEXT PRIMARY KEY,
    user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    app           TEXT NOT NULL,
    csrf_token    TEXT NOT NULL,
    auth_method   TEXT NOT NULL,
    mfa_satisfied INTEGER NOT NULL DEFAULT 0,
    restricted    INTEGER NOT NULL DEFAULT 0,
    ip            TEXT NOT NULL DEFAULT '',
    user_agent    TEXT NOT NULL DEFAULT '',
    created_at_ns INTEGER NOT NULL,
    last_seen_ns  INTEGER NOT NULL,
    expires_at_ns INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS api_tokens (
    id            TEXT PRIMARY KEY,
    user_id       TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    secret_hash   BLOB NOT NULL,
    scopes_json   TEXT NOT NULL,
    ip_allow_json TEXT NOT NULL DEFAULT '[]',
    expires_at_ns INTEGER NOT NULL DEFAULT 0,
    last_used_ns  INTEGER NOT NULL DEFAULT 0,
    revoked_at_ns INTEGER NOT NULL DEFAULT 0,
    created_at_ns INTEGER NOT NULL,
    created_by    TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_api_tokens_user ON api_tokens(user_id);

CREATE TABLE IF NOT EXISTS flows (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL UNIQUE,
    description     TEXT NOT NULL DEFAULT '',
    enabled         INTEGER NOT NULL DEFAULT 1,
    group_name      TEXT NOT NULL DEFAULT '',
    tags_json       TEXT NOT NULL DEFAULT '[]',
    revision        INTEGER NOT NULL DEFAULT 1,
    ui_revision     INTEGER NOT NULL DEFAULT 1,
    definition_json TEXT NOT NULL,
    definition_hash TEXT NOT NULL,
    ui_json         TEXT NOT NULL DEFAULT '{}',
    created_at_ns   INTEGER NOT NULL,
    updated_at_ns   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS flow_revisions (
    flow_id         TEXT NOT NULL REFERENCES flows(id) ON DELETE CASCADE,
    revision        INTEGER NOT NULL,
    definition_json TEXT NOT NULL,
    definition_hash TEXT NOT NULL,
    comment         TEXT NOT NULL DEFAULT '',
    created_by      TEXT NOT NULL DEFAULT '',
    created_at_ns   INTEGER NOT NULL,
    PRIMARY KEY (flow_id, revision)
);

CREATE TABLE IF NOT EXISTS connection_profiles (
    name          TEXT PRIMARY KEY,
    kind          TEXT NOT NULL,
    config_json   TEXT NOT NULL,
    revision      INTEGER NOT NULL DEFAULT 1,
    created_at_ns INTEGER NOT NULL,
    updated_at_ns INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS config_map (
    key           TEXT PRIMARY KEY,
    value         TEXT NOT NULL,
    description   TEXT NOT NULL DEFAULT '',
    revision      INTEGER NOT NULL DEFAULT 1,
    updated_at_ns INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS secrets (
    name          TEXT PRIMARY KEY,
    key_id        INTEGER NOT NULL,
    wrapped_dek   BLOB NOT NULL,
    ciphertext    BLOB NOT NULL,
    description   TEXT NOT NULL DEFAULT '',
    created_at_ns INTEGER NOT NULL,
    updated_at_ns INTEGER NOT NULL,
    updated_by    TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS operations (
    id               TEXT PRIMARY KEY,
    kind             TEXT NOT NULL,
    state            TEXT NOT NULL,
    target_id        TEXT NOT NULL DEFAULT '',
    progress_json    TEXT NOT NULL DEFAULT '{}',
    result_json      TEXT,
    error_json       TEXT,
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    created_by       TEXT NOT NULL DEFAULT '',
    created_at_ns    INTEGER NOT NULL,
    started_at_ns    INTEGER NOT NULL DEFAULT 0,
    finished_at_ns   INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_operations_state_created ON operations(state, created_at_ns);

CREATE TABLE IF NOT EXISTS idempotency_keys (
    principal_id          TEXT NOT NULL,
    route_id              TEXT NOT NULL,
    key                   TEXT NOT NULL,
    request_hash          TEXT NOT NULL,
    status_code           INTEGER NOT NULL,
    response_headers_json TEXT NOT NULL DEFAULT '{}',
    response_body         BLOB,
    created_at_ns         INTEGER NOT NULL,
    expires_at_ns         INTEGER NOT NULL,
    PRIMARY KEY (principal_id, route_id, key)
);
CREATE INDEX IF NOT EXISTS idx_idempotency_expires ON idempotency_keys(expires_at_ns);

CREATE TABLE IF NOT EXISTS settings (
    key           TEXT PRIMARY KEY,
    value_json    TEXT NOT NULL,
    revision      INTEGER NOT NULL DEFAULT 1,
    updated_at_ns INTEGER NOT NULL,
    updated_by    TEXT NOT NULL DEFAULT ''
);
