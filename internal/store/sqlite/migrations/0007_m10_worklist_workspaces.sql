-- SPDX-License-Identifier: MPL-2.0
-- +goose Up

CREATE TABLE IF NOT EXISTS dicom_worklist (
    flow_id          TEXT NOT NULL REFERENCES flows(id) ON DELETE CASCADE,
    item_key         TEXT NOT NULL,
    dataset_json     TEXT NOT NULL,
    patient_id       TEXT NOT NULL DEFAULT '',
    accession_number TEXT NOT NULL DEFAULT '',
    modality         TEXT NOT NULL DEFAULT '',
    station_ae       TEXT NOT NULL DEFAULT '',
    sps_start_ts     TEXT NOT NULL DEFAULT '',
    status           TEXT NOT NULL DEFAULT 'SCHEDULED',
    updated_at_ns    INTEGER NOT NULL,
    expires_at_ns    INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (flow_id, item_key)
);
CREATE INDEX IF NOT EXISTS idx_dicom_worklist_lookup ON dicom_worklist(flow_id, modality, sps_start_ts);
CREATE INDEX IF NOT EXISTS idx_dicom_worklist_expires ON dicom_worklist(expires_at_ns) WHERE expires_at_ns > 0;

CREATE TABLE IF NOT EXISTS workspaces (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL,
    owner         TEXT NOT NULL DEFAULT '',
    shared        INTEGER NOT NULL DEFAULT 0,
    layout_json   TEXT NOT NULL DEFAULT '{}',
    revision      INTEGER NOT NULL DEFAULT 1,
    updated_at_ns INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_workspaces_owner_shared ON workspaces(owner, shared);

ALTER TABLE live_messages ADD COLUMN correlation_id TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_live_messages_correlation ON live_messages(correlation_id) WHERE correlation_id != '';
