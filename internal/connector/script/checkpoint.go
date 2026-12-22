// SPDX-License-Identifier: MPL-2.0

// Package scriptconn implements custom Lua script source (poll) and destination (send) connectors.
package script

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

// CheckpointStore persists per-(flow_id, node_id) cursors in script_checkpoints.
type CheckpointStore struct {
	db  *sqlite.Store
	clk clock.Clock
}

// NewCheckpointStore constructs a CheckpointStore backed by db.
func NewCheckpointStore(db *sqlite.Store, clk clock.Clock) (*CheckpointStore, error) {
	if db == nil {
		return nil, errs.New(errs.KindValidation, "scriptconn.nil_db", "sqlite store must not be nil")
	}
	if clk == nil {
		clk = clock.Real()
	}
	return &CheckpointStore{db: db, clk: clk}, nil
}

// Load retrieves the persisted cursor object for (flowID, nodeID). Returns empty map if unset.
func (s *CheckpointStore) Load(ctx context.Context, flowID, nodeID string) (map[string]any, error) {
	var raw string
	err := s.db.Reader().QueryRowContext(ctx,
		`SELECT cursor_json FROM script_checkpoints WHERE flow_id = ? AND node_id = ?`,
		flowID, nodeID,
	).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return map[string]any{}, nil
	}
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "scriptconn.checkpoint_load", "load script checkpoint", err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, errs.Wrap(errs.KindInternal, "scriptconn.checkpoint_decode", "decode cursor json", err)
	}
	if out == nil {
		out = map[string]any{}
	}
	return out, nil
}

// Save commits cursor atomically for (flowID, nodeID).
func (s *CheckpointStore) Save(ctx context.Context, flowID, nodeID string, cursor map[string]any) error {
	if cursor == nil {
		cursor = map[string]any{}
	}
	raw, err := json.Marshal(cursor)
	if err != nil {
		return errs.Wrap(errs.KindValidation, "scriptconn.checkpoint_encode", "encode cursor json", err)
	}
	nowNs := s.clk.Now().UTC().UnixNano()
	return s.db.Submit(ctx, sqlite.Unit{
		Flow: "_script_checkpoint",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx,
				`INSERT INTO script_checkpoints(flow_id, node_id, cursor_json, updated_at_ns)
				 VALUES (?, ?, ?, ?)
				 ON CONFLICT(flow_id, node_id) DO UPDATE
				 SET cursor_json = excluded.cursor_json, updated_at_ns = excluded.updated_at_ns`,
				flowID, nodeID, string(raw), nowNs,
			)
			return err
		},
	})
}
