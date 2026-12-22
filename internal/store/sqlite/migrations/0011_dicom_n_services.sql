-- SPDX-License-Identifier: MPL-2.0
-- DICOM N-Services: Storage Commitment Push Model and Modality Performed Procedure Step (§16.1.18).
-- +goose Up

CREATE TABLE IF NOT EXISTS dicom_committed_instances (
    flow_id          TEXT NOT NULL DEFAULT '',
    sop_class_uid    TEXT NOT NULL,
    sop_instance_uid TEXT NOT NULL,
    blob_sha256      TEXT NOT NULL DEFAULT '',
    parquet_file_id  TEXT NOT NULL DEFAULT '',
    pacs_ae          TEXT NOT NULL DEFAULT '',
    stored_at_ns     INTEGER NOT NULL,
    PRIMARY KEY (flow_id, sop_instance_uid)
);

CREATE INDEX IF NOT EXISTS idx_dicom_committed_sop_instance ON dicom_committed_instances(sop_instance_uid);

CREATE TABLE IF NOT EXISTS dicom_storage_commitments (
    transaction_uid TEXT PRIMARY KEY,
    flow_id         TEXT NOT NULL DEFAULT '',
    calling_ae      TEXT NOT NULL,
    called_ae       TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending',
    referenced_json TEXT NOT NULL DEFAULT '[]',
    failed_json     TEXT NOT NULL DEFAULT '[]',
    report_mode     TEXT NOT NULL DEFAULT 'same_association',
    created_at_ns   INTEGER NOT NULL,
    completed_at_ns INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_dicom_storage_commit_flow_status ON dicom_storage_commitments(flow_id, status);

CREATE TABLE IF NOT EXISTS dicom_mpps (
    flow_id              TEXT NOT NULL DEFAULT '',
    sop_instance_uid     TEXT NOT NULL,
    calling_ae           TEXT NOT NULL DEFAULT '',
    patient_id           TEXT NOT NULL DEFAULT '',
    accession_number     TEXT NOT NULL DEFAULT '',
    modality             TEXT NOT NULL DEFAULT '',
    performed_station_ae TEXT NOT NULL DEFAULT '',
    status               TEXT NOT NULL DEFAULT 'IN PROGRESS',
    dataset_json         TEXT NOT NULL DEFAULT '{}',
    dose_json            TEXT NOT NULL DEFAULT '{}',
    created_at_ns        INTEGER NOT NULL,
    updated_at_ns        INTEGER NOT NULL,
    PRIMARY KEY (flow_id, sop_instance_uid)
);

CREATE INDEX IF NOT EXISTS idx_dicom_mpps_flow_status_upd ON dicom_mpps(flow_id, status, updated_at_ns);

