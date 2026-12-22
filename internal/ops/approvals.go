// SPDX-License-Identifier: MPL-2.0

// Package ops implements M5 operational governance: four-eyes approval queues
// and alert rules/evaluation/webhook notifications.
package ops

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/audit"
	jclk "github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

const (
	ApprovalPending  = "pending"
	ApprovalApproved = "approved"
	ApprovalRejected = "rejected"
	ApprovalExpired  = "expired"

	defaultApprovalTTL = 24 * time.Hour
)

// ApprovalRequest represents one dual-control (four-eyes) action awaiting or having a second-person decision.
type ApprovalRequest struct {
	ID           string `json:"id"`
	Action       string `json:"action"`
	ResourceKind string `json:"resource_kind"`
	ResourceID   string `json:"resource_id,omitempty"`
	PayloadJSON  string `json:"payload_json,omitempty"`
	Reason       string `json:"reason,omitempty"`
	Status       string `json:"status"`
	RequestedBy  string `json:"requested_by"`
	DecidedBy    string `json:"decided_by,omitempty"`
	DecisionNote string `json:"decision_note,omitempty"`
	CreatedAt    int64  `json:"created_at_ns"`
	ExpiresAt    int64  `json:"expires_at_ns"`
	DecidedAt    int64  `json:"decided_at_ns,omitempty"`
}

// CreateApprovalInput submits a pending dual-control approval request.
type CreateApprovalInput struct {
	Action       string        `json:"action"`
	ResourceKind string        `json:"resource_kind,omitempty"`
	ResourceID   string        `json:"resource_id,omitempty"`
	PayloadJSON  string        `json:"payload_json,omitempty"`
	Reason       string        `json:"reason,omitempty"`
	RequestedBy  string        `json:"requested_by"`
	TTL          time.Duration `json:"ttl,omitempty"`
}

// ApprovalStore persists and enforces four-eyes invariants over approval_requests.
type ApprovalStore struct {
	db    *sqlite.Store
	clk   jclk.Clock
	idg   *ids.Generator
	audit *audit.Store
}

// NewApprovalStore constructs an ApprovalStore.
func NewApprovalStore(db *sqlite.Store, clk jclk.Clock, idg *ids.Generator, aud *audit.Store) (*ApprovalStore, error) {
	if db == nil {
		return nil, errs.New(errs.KindValidation, "nil_sqlite_store", "sqlite store is required")
	}
	if clk == nil {
		clk = jclk.Real()
	}
	if idg == nil {
		idg = ids.NewGenerator(clk, nil)
	}
	return &ApprovalStore{db: db, clk: clk, idg: idg, audit: aud}, nil
}

// RequiresFourEyes reports whether action is guarded by four-eyes approval policy.
func RequiresFourEyes(cfg config.SecurityConfig, action string) bool {
	want := strings.TrimSpace(action)
	if want == "" {
		return false
	}
	for _, a := range cfg.FourEyes {
		if strings.TrimSpace(a) == want {
			return true
		}
	}
	return false
}

// Create inserts a pending four-eyes approval request.
func (s *ApprovalStore) Create(ctx context.Context, in CreateApprovalInput) (ApprovalRequest, error) {
	action := strings.TrimSpace(in.Action)
	if action == "" {
		return ApprovalRequest{}, errs.Validation("approval action is required", errs.FieldError{
			Pointer: "/action", Code: "required", Message: "action must not be empty",
		})
	}
	reqBy := strings.TrimSpace(in.RequestedBy)
	if reqBy == "" {
		return ApprovalRequest{}, errs.Validation("requested_by is required", errs.FieldError{
			Pointer: "/requested_by", Code: "required", Message: "requested_by must not be empty",
		})
	}
	resKind := strings.TrimSpace(in.ResourceKind)
	if resKind == "" {
		resKind = "global"
	}
	payload := strings.TrimSpace(in.PayloadJSON)
	if payload == "" {
		payload = "{}"
	}
	ttl := in.TTL
	if ttl <= 0 {
		ttl = defaultApprovalTTL
	}
	uid, err := s.idg.New()
	if err != nil {
		return ApprovalRequest{}, err
	}
	now := s.clk.Now().UTC()
	nowNs := now.UnixNano()
	expNs := now.Add(ttl).UnixNano()

	req := ApprovalRequest{
		ID:           string(uid),
		Action:       action,
		ResourceKind: resKind,
		ResourceID:   strings.TrimSpace(in.ResourceID),
		PayloadJSON:  payload,
		Reason:       strings.TrimSpace(in.Reason),
		Status:       ApprovalPending,
		RequestedBy:  reqBy,
		CreatedAt:    nowNs,
		ExpiresAt:    expNs,
	}

	err = s.db.Submit(ctx, sqlite.Unit{
		Flow: "_ops",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, execErr := tx.ExecContext(ctx, `
				INSERT INTO approval_requests(
					id, action, resource_kind, resource_id, payload_json, reason, status,
					requested_by, decided_by, decision_note, created_at, expires_at, decided_at
				) VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, '', '', ?, ?, 0)`,
				req.ID, req.Action, req.ResourceKind, req.ResourceID, req.PayloadJSON,
				req.Reason, req.RequestedBy, req.CreatedAt, req.ExpiresAt)
			return execErr
		},
	})
	if err != nil {
		return ApprovalRequest{}, err
	}
	s.recordAudit(ctx, req.RequestedBy, "approval.create", req.ID, map[string]any{
		"action": req.Action, "resource_kind": req.ResourceKind, "resource_id": req.ResourceID,
	})
	return req, nil
}

// Get returns a single approval request by ID, marking it expired if its TTL has elapsed.
func (s *ApprovalStore) Get(ctx context.Context, id string) (ApprovalRequest, error) {
	nowNs := s.clk.Now().UnixNano()
	var req ApprovalRequest
	err := s.db.Reader().QueryRowContext(ctx, `
		SELECT id, action, resource_kind, resource_id, payload_json, reason, status,
		       requested_by, decided_by, decision_note, created_at, expires_at, decided_at
		FROM approval_requests WHERE id=?`, strings.TrimSpace(id)).Scan(
		&req.ID, &req.Action, &req.ResourceKind, &req.ResourceID, &req.PayloadJSON, &req.Reason,
		&req.Status, &req.RequestedBy, &req.DecidedBy, &req.DecisionNote,
		&req.CreatedAt, &req.ExpiresAt, &req.DecidedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return ApprovalRequest{}, errs.New(errs.KindNotFound, "approval_not_found", "approval request not found")
	}
	if err != nil {
		return ApprovalRequest{}, err
	}
	if req.Status == ApprovalPending && nowNs > req.ExpiresAt {
		req.Status = ApprovalExpired
		_ = s.markExpired(ctx, req.ID)
	}
	return req, nil
}

// List queries approval requests filtered optionally by status ("pending", "approved", "rejected", "expired").
func (s *ApprovalStore) List(ctx context.Context, statusFilter string, limit int) ([]ApprovalRequest, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	nowNs := s.clk.Now().UnixNano()
	// Expire any stale pending rows before listing.
	_ = s.db.Submit(ctx, sqlite.Unit{
		Flow: "_ops",
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `
				UPDATE approval_requests SET status='expired'
				WHERE status='pending' AND expires_at < ?`, nowNs)
			return err
		},
	})

	query := `
		SELECT id, action, resource_kind, resource_id, payload_json, reason, status,
		       requested_by, decided_by, decision_note, created_at, expires_at, decided_at
		FROM approval_requests`
	var args []any
	if st := strings.TrimSpace(statusFilter); st != "" {
		query += ` WHERE status=?`
		args = append(args, st)
	}
	query += ` ORDER BY created_at DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.Reader().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ApprovalRequest
	for rows.Next() {
		var r ApprovalRequest
		if err := rows.Scan(
			&r.ID, &r.Action, &r.ResourceKind, &r.ResourceID, &r.PayloadJSON, &r.Reason,
			&r.Status, &r.RequestedBy, &r.DecidedBy, &r.DecisionNote,
			&r.CreatedAt, &r.ExpiresAt, &r.DecidedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Decide approves or rejects a pending request, enforcing the strict four-eyes invariant deciderID != requestedBy.
func (s *ApprovalStore) Decide(ctx context.Context, id, deciderID string, approve bool, note string) (ApprovalRequest, error) {
	decider := strings.TrimSpace(deciderID)
	if decider == "" {
		return ApprovalRequest{}, errs.Validation("decider_id is required", errs.FieldError{
			Pointer: "/decided_by", Code: "required", Message: "decider_id must not be empty",
		})
	}
	nowNs := s.clk.Now().UnixNano()
	newStatus := ApprovalRejected
	if approve {
		newStatus = ApprovalApproved
	}

	var updated ApprovalRequest
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: "_ops",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			err := tx.QueryRowContext(ctx, `
				SELECT id, action, resource_kind, resource_id, payload_json, reason, status,
				       requested_by, decided_by, decision_note, created_at, expires_at, decided_at
				FROM approval_requests WHERE id=?`, strings.TrimSpace(id)).Scan(
				&updated.ID, &updated.Action, &updated.ResourceKind, &updated.ResourceID,
				&updated.PayloadJSON, &updated.Reason, &updated.Status, &updated.RequestedBy,
				&updated.DecidedBy, &updated.DecisionNote, &updated.CreatedAt, &updated.ExpiresAt,
				&updated.DecidedAt,
			)
			if errors.Is(err, sql.ErrNoRows) {
				return errs.New(errs.KindNotFound, "approval_not_found", "approval request not found")
			}
			if err != nil {
				return err
			}
			if updated.RequestedBy == decider {
				return errs.New(errs.KindForbidden, "self_approval_forbidden", "requester cannot approve or reject their own request (four-eyes required)")
			}
			if updated.Status != ApprovalPending {
				return errs.New(errs.KindConflict, "approval_already_decided", "approval request is already finalized")
			}
			if nowNs > updated.ExpiresAt {
				_, _ = tx.ExecContext(ctx, `UPDATE approval_requests SET status='expired' WHERE id=?`, updated.ID)
				return errs.New(errs.KindConflict, "approval_expired", "approval request has expired")
			}
			noteTrim := strings.TrimSpace(note)
			if _, err := tx.ExecContext(ctx, `
				UPDATE approval_requests
				SET status=?, decided_by=?, decision_note=?, decided_at=?
				WHERE id=? AND status='pending'`,
				newStatus, decider, noteTrim, nowNs, updated.ID); err != nil {
				return err
			}
			updated.Status = newStatus
			updated.DecidedBy = decider
			updated.DecisionNote = noteTrim
			updated.DecidedAt = nowNs
			return nil
		},
	})
	if err != nil {
		return ApprovalRequest{}, err
	}

	act := "approval.reject"
	if approve {
		act = "approval.approve"
	}
	s.recordAudit(ctx, decider, act, updated.ID, map[string]any{
		"action": updated.Action, "requested_by": updated.RequestedBy, "note": updated.DecisionNote,
	})
	return updated, nil
}

func (s *ApprovalStore) markExpired(ctx context.Context, id string) error {
	return s.db.Submit(ctx, sqlite.Unit{
		Flow: "_ops",
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE approval_requests SET status='expired' WHERE id=? AND status='pending'`, id)
			return err
		},
	})
}

func (s *ApprovalStore) recordAudit(ctx context.Context, actor, action, resID string, detail map[string]any) {
	if s.audit == nil {
		return
	}
	ev := audit.NewUserRoleEvent("user", actor, actor, "", "", action, "approval", resID, audit.OutcomeSuccess, detail)
	_, _ = s.audit.RecordSync(ctx, ev)
}
