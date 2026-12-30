-- SPDX-License-Identifier: MPL-2.0
-- +goose Up

ALTER TABLE library_versions ADD COLUMN language TEXT NOT NULL DEFAULT 'lua';
