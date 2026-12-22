// SPDX-License-Identifier: MPL-2.0

package file

import (
	"context"
	"database/sql"
	"errors"

	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

// SeenStore tracks file_seen entries in SQLite for crash-safe idempotent ingest.
type SeenStore struct {
	db *sqlite.Store
}

// NewSeenStore constructs a SeenStore over cpDB.
func NewSeenStore(db *sqlite.Store) (*SeenStore, error) {
	if db == nil {
		return nil, errs.New(errs.KindValidation, "nil_sqlite_store", "sqlite store is required")
	}
	return &SeenStore{db: db}, nil
}

// TryClaim atomically claims (flowID, nodeID, path, size, mtimeNs) if not previously seen.
func (s *SeenStore) TryClaim(ctx context.Context, flowID, nodeID, relPath string, size, mtimeNs int64, etag string, nowNs int64) (bool, error) {
	var claimed bool
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: flowID,
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, `
				INSERT INTO file_seen (flow_id, node_id, path, size, mtime_ns, etag, first_seen, completed_at, status, error_text)
				VALUES (?, ?, ?, ?, ?, ?, ?, 0, 'ingesting', '')
				ON CONFLICT (flow_id, node_id, path, size, mtime_ns) DO NOTHING`,
				flowID, nodeID, relPath, size, mtimeNs, etag, nowNs)
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			claimed = n == 1
			return nil
		},
	})
	return claimed, err
}

// MarkDone updates the claimed file version as finished.
func (s *SeenStore) MarkDone(ctx context.Context, flowID, nodeID, relPath string, size, mtimeNs, doneNs int64) error {
	return s.db.Submit(ctx, sqlite.Unit{
		Flow: flowID,
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `
				UPDATE file_seen SET status='done', completed_at=?
				WHERE flow_id=? AND node_id=? AND path=? AND size=? AND mtime_ns=?`,
				doneNs, flowID, nodeID, relPath, size, mtimeNs)
			return err
		},
	})
}

// MarkError records a permanent ingest/processing failure for the file version.
func (s *SeenStore) MarkError(ctx context.Context, flowID, nodeID, relPath string, size, mtimeNs int64, errText string, doneNs int64) error {
	return s.db.Submit(ctx, sqlite.Unit{
		Flow: flowID,
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `
				UPDATE file_seen SET status='error', error_text=?, completed_at=?
				WHERE flow_id=? AND node_id=? AND path=? AND size=? AND mtime_ns=?`,
				errText, doneNs, flowID, nodeID, relPath, size, mtimeNs)
			return err
		},
	})
}

// Status returns the current recorded status for a file version ("", "ingesting", "done", "error").
func (s *SeenStore) Status(ctx context.Context, flowID, nodeID, relPath string, size, mtimeNs int64) (string, error) {
	var st string
	err := s.db.Reader().QueryRowContext(ctx, `
		SELECT status FROM file_seen
		WHERE flow_id=? AND node_id=? AND path=? AND size=? AND mtime_ns=?`,
		flowID, nodeID, relPath, size, mtimeNs).Scan(&st)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return st, err
}

// PruneOlderThan deletes finished entries older than cutoffNs.
func (s *SeenStore) PruneOlderThan(ctx context.Context, flowID, nodeID string, cutoffNs int64) (int64, error) {
	var deleted int64
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: flowID,
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, `
				DELETE FROM file_seen
				WHERE flow_id=? AND node_id=? AND status IN ('done','error') AND first_seen < ?`,
				flowID, nodeID, cutoffNs)
			if err != nil {
				return err
			}
			deleted, err = res.RowsAffected()
			return err
		},
	})
	return deleted, err
}
