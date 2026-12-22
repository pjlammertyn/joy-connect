// SPDX-License-Identifier: MPL-2.0

package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

// OperationState identifies the lifecycle state of an async API operation (api.md §6).
type OperationState string

const (
	OpPending   OperationState = "pending"
	OpRunning   OperationState = "running"
	OpSucceeded OperationState = "succeeded"
	OpFailed    OperationState = "failed"
	OpCancelled OperationState = "cancelled"
)

// Operation describes a tracked asynchronous action persisted in SQLite.
type Operation struct {
	ID              string          `json:"id"`
	Kind            string          `json:"kind"`
	State           OperationState  `json:"state"`
	TargetID        string          `json:"target_id,omitempty"`
	Progress        json.RawMessage `json:"progress"`
	Result          json.RawMessage `json:"result,omitempty"`
	Error           json.RawMessage `json:"error,omitempty"`
	CancelRequested bool            `json:"cancel_requested"`
	CreatedBy       string          `json:"created_by,omitempty"`
	CreatedAt       time.Time       `json:"created_at"`
	StartedAt       *time.Time      `json:"started_at,omitempty"`
	FinishedAt      *time.Time      `json:"finished_at,omitempty"`
}

// OperationStore persists async operation records and handles startup interruption recovery.
type OperationStore struct {
	db  *sqlite.Store
	clk clock.Clock
	idg *ids.Generator
}

// NewOperationStore constructs an OperationStore backed by db.
func NewOperationStore(db *sqlite.Store, clk clock.Clock, idg *ids.Generator) (*OperationStore, error) {
	if db == nil {
		return nil, errs.New(errs.KindValidation, "nil_sqlite_store", "sqlite store must not be nil")
	}
	if clk == nil {
		clk = clock.Real()
	}
	if idg == nil {
		idg = ids.NewGenerator(clk, nil)
	}
	return &OperationStore{db: db, clk: clk, idg: idg}, nil
}

// Create inserts a new operation in pending state.
func (s *OperationStore) Create(ctx context.Context, kind, targetID, createdBy string) (Operation, error) {
	if strings.TrimSpace(kind) == "" {
		return Operation{}, errs.New(errs.KindValidation, "empty_operation_kind", "operation kind must not be empty")
	}
	uid, err := s.idg.New()
	if err != nil {
		return Operation{}, errs.Wrap(errs.KindInternal, "operation_id_failed", "generate operation id", err)
	}
	now := s.clk.Now().UTC()
	nowNs := now.UnixNano()
	op := Operation{
		ID:        uid.String(),
		Kind:      kind,
		State:     OpPending,
		TargetID:  targetID,
		Progress:  json.RawMessage(`{}`),
		CreatedBy: createdBy,
		CreatedAt: now,
	}

	err = s.db.Submit(ctx, sqlite.Unit{
		Flow: "_operations",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `
				INSERT INTO operations(
					id, kind, state, target_id, progress_json, cancel_requested,
					created_by, created_at_ns, started_at_ns, finished_at_ns
				) VALUES (?, ?, ?, ?, '{}', 0, ?, ?, 0, 0)
			`, op.ID, op.Kind, string(op.State), op.TargetID, op.CreatedBy, nowNs)
			return err
		},
	})
	if err != nil {
		return Operation{}, err
	}
	return op, nil
}

// Start transitions an operation from pending to running.
func (s *OperationStore) Start(ctx context.Context, opID string) error {
	nowNs := s.clk.Now().UnixNano()
	return s.db.Submit(ctx, sqlite.Unit{
		Flow: "_operations",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, `
				UPDATE operations SET state = ?, started_at_ns = ? WHERE id = ? AND state = ?
			`, string(OpRunning), nowNs, opID, string(OpPending))
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return errs.New(errs.KindConflict, "invalid_operation_state", fmt.Sprintf("operation %s is not pending", opID))
			}
			return nil
		},
	})
}

// UpdateProgress stores progress JSON for a running operation.
func (s *OperationStore) UpdateProgress(ctx context.Context, opID string, progress any) error {
	raw, err := marshalRawOrDefault(progress, "{}")
	if err != nil {
		return err
	}
	return s.db.Submit(ctx, sqlite.Unit{
		Flow: "_operations",
		Prio: sqlite.PrioLow,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE operations SET progress_json = ? WHERE id = ? AND state = ?`, raw, opID, string(OpRunning))
			return err
		},
	})
}

// Complete marks an operation succeeded with optional result payload.
func (s *OperationStore) Complete(ctx context.Context, opID string, result any) error {
	raw, err := marshalNullableJSON(result)
	if err != nil {
		return err
	}
	nowNs := s.clk.Now().UnixNano()
	return s.db.Submit(ctx, sqlite.Unit{
		Flow: "_operations",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, `
				UPDATE operations SET state = ?, result_json = ?, finished_at_ns = ?
				WHERE id = ? AND state IN (?, ?)
			`, string(OpSucceeded), raw, nowNs, opID, string(OpPending), string(OpRunning))
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return errs.New(errs.KindConflict, "invalid_operation_state", "operation already finished")
			}
			return nil
		},
	})
}

// Fail marks an operation failed with optional structured error payload.
func (s *OperationStore) Fail(ctx context.Context, opID string, errPayload any) error {
	raw, err := marshalNullableJSON(errPayload)
	if err != nil {
		return err
	}
	nowNs := s.clk.Now().UnixNano()
	return s.db.Submit(ctx, sqlite.Unit{
		Flow: "_operations",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, `
				UPDATE operations SET state = ?, error_json = ?, finished_at_ns = ?
				WHERE id = ? AND state IN (?, ?)
			`, string(OpFailed), raw, nowNs, opID, string(OpPending), string(OpRunning))
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return errs.New(errs.KindConflict, "invalid_operation_state", "operation already finished")
			}
			return nil
		},
	})
}

// RequestCancel sets cancel_requested=1 and immediately cancels pending operations.
func (s *OperationStore) RequestCancel(ctx context.Context, opID string) error {
	nowNs := s.clk.Now().UnixNano()
	return s.db.Submit(ctx, sqlite.Unit{
		Flow: "_operations",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			var state string
			err := tx.QueryRowContext(ctx, `SELECT state FROM operations WHERE id = ?`, opID).Scan(&state)
			if err == sql.ErrNoRows {
				return errs.New(errs.KindNotFound, "operation_not_found", "operation not found")
			}
			if err != nil {
				return err
			}
			switch OperationState(state) {
			case OpPending:
				_, err = tx.ExecContext(ctx, `
					UPDATE operations SET state = ?, cancel_requested = 1, finished_at_ns = ? WHERE id = ?
				`, string(OpCancelled), nowNs, opID)
				return err
			case OpRunning:
				_, err = tx.ExecContext(ctx, `UPDATE operations SET cancel_requested = 1 WHERE id = ?`, opID)
				return err
			default:
				return nil
			}
		},
	})
}

// MarkCancelled transitions a running operation to cancelled after stopping safely.
func (s *OperationStore) MarkCancelled(ctx context.Context, opID string) error {
	nowNs := s.clk.Now().UnixNano()
	return s.db.Submit(ctx, sqlite.Unit{
		Flow: "_operations",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `
				UPDATE operations SET state = ?, cancel_requested = 1, finished_at_ns = ?
				WHERE id = ? AND state IN (?, ?)
			`, string(OpCancelled), nowNs, opID, string(OpPending), string(OpRunning))
			return err
		},
	})
}

// Get fetches a single operation by ID.
func (s *OperationStore) Get(ctx context.Context, opID string) (Operation, error) {
	row := s.db.Reader().QueryRowContext(ctx, `
		SELECT id, kind, state, target_id, progress_json, result_json, error_json,
		       cancel_requested, created_by, created_at_ns, started_at_ns, finished_at_ns
		FROM operations WHERE id = ?
	`, opID)
	op, err := scanOperation(row)
	if err == sql.ErrNoRows {
		return Operation{}, errs.New(errs.KindNotFound, "operation_not_found", "operation not found")
	}
	return op, err
}

// List returns recent operations optionally filtered by createdBy.
func (s *OperationStore) List(ctx context.Context, createdBy string, limit int) ([]Operation, error) {
	if limit <= 0 || limit > 1000 {
		limit = 50
	}
	q := `SELECT id, kind, state, target_id, progress_json, result_json, error_json,
	             cancel_requested, created_by, created_at_ns, started_at_ns, finished_at_ns
	      FROM operations`
	var args []any
	if createdBy != "" {
		q += ` WHERE created_by = ?`
		args = append(args, createdBy)
	}
	q += ` ORDER BY created_at_ns DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.Reader().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Operation
	for rows.Next() {
		op, err := scanOperation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, op)
	}
	return out, rows.Err()
}

// RecoverInterrupted marks any operations stuck in running state on startup as failed: interrupted (api.md §6).
func (s *OperationStore) RecoverInterrupted(ctx context.Context) (int64, error) {
	nowNs := s.clk.Now().UnixNano()
	const interruptedErr = `{"code":"interrupted","message":"operation interrupted by engine restart"}`
	var affected int64
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: "_operations",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, `
				UPDATE operations SET state = ?, error_json = ?, finished_at_ns = ?
				WHERE state = ?
			`, string(OpFailed), interruptedErr, nowNs, string(OpRunning))
			if err != nil {
				return err
			}
			affected, _ = res.RowsAffected()
			return nil
		},
	})
	return affected, err
}

type opScanner interface {
	Scan(dest ...any) error
}

func scanOperation(s opScanner) (Operation, error) {
	var op Operation
	var state, progJSON string
	var resJSON, errJSON sql.NullString
	var cancelInt int
	var crNs, stNs, finNs int64
	if err := s.Scan(
		&op.ID, &op.Kind, &state, &op.TargetID, &progJSON, &resJSON, &errJSON,
		&cancelInt, &op.CreatedBy, &crNs, &stNs, &finNs,
	); err != nil {
		return Operation{}, err
	}
	op.State = OperationState(state)
	op.Progress = json.RawMessage(progJSON)
	if resJSON.Valid && resJSON.String != "" {
		op.Result = json.RawMessage(resJSON.String)
	}
	if errJSON.Valid && errJSON.String != "" {
		op.Error = json.RawMessage(errJSON.String)
	}
	op.CancelRequested = cancelInt != 0
	op.CreatedAt = time.Unix(0, crNs).UTC()
	if stNs > 0 {
		t := time.Unix(0, stNs).UTC()
		op.StartedAt = &t
	}
	if finNs > 0 {
		t := time.Unix(0, finNs).UTC()
		op.FinishedAt = &t
	}
	return op, nil
}

func marshalRawOrDefault(v any, fallback string) (string, error) {
	if v == nil {
		return fallback, nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func marshalNullableJSON(v any) (sql.NullString, error) {
	if v == nil {
		return sql.NullString{}, nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return sql.NullString{}, err
	}
	return sql.NullString{String: string(b), Valid: true}, nil
}
