-- SPDX-License-Identifier: MPL-2.0
-- Make audit_checkpoints append-only for PostgreSQL (M-9).
-- +goose Up

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION audit_checkpoints_immutable_fn() RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'audit_checkpoints is append-only';
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd

DROP TRIGGER IF EXISTS trg_audit_checkpoints_no_update ON audit_checkpoints;
CREATE TRIGGER trg_audit_checkpoints_no_update
BEFORE UPDATE ON audit_checkpoints
FOR EACH ROW EXECUTE FUNCTION audit_checkpoints_immutable_fn();

DROP TRIGGER IF EXISTS trg_audit_checkpoints_no_delete ON audit_checkpoints;
CREATE TRIGGER trg_audit_checkpoints_no_delete
BEFORE DELETE ON audit_checkpoints
FOR EACH ROW EXECUTE FUNCTION audit_checkpoints_immutable_fn();
