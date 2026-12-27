// SPDX-License-Identifier: MPL-2.0

// Package flowconn implements durable cross-flow handoff (flow-writer -> flow-reader)
// with accept_from access control, cycle detection, SQLite idempotency deduplication, and blob-ref preservation.
package flowconn

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/pjlammertyn/joy-connect/internal/blob"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

// MaxHandoffHops is the hard upper bound on cross-flow handoff chain length.
const MaxHandoffHops = 16

// HandoffRequest carries a message handed off from a source flow-writer to a target flow-reader.
type HandoffRequest struct {
	SourceFlowID   string
	TargetFlowID   string
	TargetNodeID   string
	IdempotencyKey string
	Chain          []string // ordered list of flow IDs already traversed
	Payload        []byte
	SourceMap      map[string]string
	BlobRefs       []blob.Ref
}

// HandoffResult reports the target flow message ID created (or deduplicated).
type HandoffResult struct {
	TargetFlowID    string `json:"target_flow_id"`
	TargetMessageID int64  `json:"target_message_id"`
	Deduplicated    bool   `json:"deduplicated"`
}

// TargetSubmitter ingests a payload into a deployed target flow and returns the assigned target message ID.
type TargetSubmitter interface {
	SubmitHandoff(ctx context.Context, targetFlowID, targetNodeID string, payload []byte, meta map[string]string) (int64, error)
}

// TargetSubmitFunc adapts a function to TargetSubmitter.
type TargetSubmitFunc func(ctx context.Context, targetFlowID, targetNodeID string, payload []byte, meta map[string]string) (int64, error)

// SubmitHandoff invokes fn.
func (fn TargetSubmitFunc) SubmitHandoff(ctx context.Context, targetFlowID, targetNodeID string, payload []byte, meta map[string]string) (int64, error) {
	return fn(ctx, targetFlowID, targetNodeID, payload, meta)
}

// Router manages target accept_from rules, cycle prevention, deduplication, and blob reference propagation.
type Router struct {
	db        *sqlite.Store
	blobs     *blob.Store
	submitter TargetSubmitter
	clk       clock.Clock
	mu        sync.RWMutex
	policies  map[string][]string // targetFlowID -> allowed sourceFlowIDs (or "*")
}

// NewRouter constructs a cross-flow handoff Router.
func NewRouter(db *sqlite.Store, blobs *blob.Store, submitter TargetSubmitter, clk clock.Clock) (*Router, error) {
	if db == nil {
		return nil, errs.New(errs.KindValidation, "flowconn.nil_db", "sqlite store must not be nil")
	}
	if submitter == nil {
		return nil, errs.New(errs.KindValidation, "flowconn.nil_submitter", "target submitter must not be nil")
	}
	if clk == nil {
		clk = clock.Real()
	}
	return &Router{
		db:        db,
		blobs:     blobs,
		submitter: submitter,
		clk:       clk,
		policies:  make(map[string][]string),
	}, nil
}

// RegisterTarget configures which source flows may hand off messages into targetFlowID.
func (r *Router) RegisterTarget(targetFlowID string, acceptFrom []string) {
	cp := make([]string, len(acceptFrom))
	copy(cp, acceptFrom)
	r.mu.Lock()
	r.policies[targetFlowID] = cp
	r.mu.Unlock()
}

// Handoff enforces accept_from, cycle detection, idempotency deduplication, target delivery, and blob linking.
func (r *Router) Handoff(ctx context.Context, req HandoffRequest) (HandoffResult, error) {
	if strings.TrimSpace(req.SourceFlowID) == "" || strings.TrimSpace(req.TargetFlowID) == "" {
		return HandoffResult{}, errs.New(errs.KindValidation, "flowconn.invalid_flow_ids", "source and target flow IDs are required")
	}

	if err := r.checkPolicy(req.SourceFlowID, req.TargetFlowID); err != nil {
		return HandoffResult{}, err
	}

	chain := append([]string(nil), req.Chain...)
	if len(chain) == 0 || chain[len(chain)-1] != req.SourceFlowID {
		chain = append(chain, req.SourceFlowID)
	}
	if slices.Contains(chain, req.TargetFlowID) {
		return HandoffResult{}, errs.New(errs.KindConflict, "flowconn.cycle_detected",
			fmt.Sprintf("cross-flow cycle detected: %s -> %s", strings.Join(chain, " -> "), req.TargetFlowID))
	}
	if len(chain) >= MaxHandoffHops {
		return HandoffResult{}, errs.New(errs.KindConflict, "flowconn.max_hops_exceeded",
			fmt.Sprintf("cross-flow handoff chain exceeded maximum hop limit (%d)", MaxHandoffHops))
	}

	if req.IdempotencyKey != "" {
		var existingMsgID int64
		err := r.db.Reader().QueryRowContext(ctx,
			`SELECT target_message_id FROM flow_handoff_dedup WHERE target_flow_id = ? AND idempotency_key = ?`,
			req.TargetFlowID, req.IdempotencyKey,
		).Scan(&existingMsgID)
		if err == nil {
			return HandoffResult{
				TargetFlowID:    req.TargetFlowID,
				TargetMessageID: existingMsgID,
				Deduplicated:    true,
			}, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return HandoffResult{}, errs.Wrap(errs.KindInternal, "flowconn.dedup_query", "check handoff idempotency", err)
		}
	}

	meta := make(map[string]string, len(req.SourceMap)+3)
	for k, v := range req.SourceMap {
		meta[k] = v
	}
	meta["handoff_source_flow"] = req.SourceFlowID
	meta["handoff_chain"] = strings.Join(append(chain, req.TargetFlowID), ",")
	if req.IdempotencyKey != "" {
		meta["handoff_idempotency_key"] = req.IdempotencyKey
	}

	msgID, err := r.submitter.SubmitHandoff(ctx, req.TargetFlowID, req.TargetNodeID, req.Payload, meta)
	if err != nil {
		return HandoffResult{}, err
	}

	nowNs := r.clk.Now().UTC().UnixNano()
	err = r.db.Submit(ctx, sqlite.Unit{
		Flow: "_flow_handoff",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			if req.IdempotencyKey != "" {
				if _, err := tx.ExecContext(ctx,
					`INSERT INTO flow_handoff_dedup(target_flow_id, idempotency_key, target_message_id, created_at_ns)
					 VALUES (?, ?, ?, ?) ON CONFLICT(target_flow_id, idempotency_key) DO NOTHING`,
					req.TargetFlowID, req.IdempotencyKey, msgID, nowNs,
				); err != nil {
					return err
				}
			}
			if r.blobs != nil && len(req.BlobRefs) > 0 {
				ownerID := fmt.Sprintf("%s/%d/0", req.TargetFlowID, msgID)
				if err := r.blobs.Link(tx, "message", ownerID, req.BlobRefs); err != nil {
					return err
				}
			}
			return nil
		},
	})
	if err != nil {
		return HandoffResult{}, errs.Wrap(errs.KindInternal, "flowconn.record_failed", "record handoff metadata", err)
	}

	return HandoffResult{
		TargetFlowID:    req.TargetFlowID,
		TargetMessageID: msgID,
	}, nil
}

func (r *Router) checkPolicy(sourceFlowID, targetFlowID string) error {
	r.mu.RLock()
	allowed, ok := r.policies[targetFlowID]
	r.mu.RUnlock()
	if !ok || len(allowed) == 0 {
		return errs.New(errs.KindForbidden, "flowconn.accept_denied",
			fmt.Sprintf("target flow %q has no accept_from policy allowing %q", targetFlowID, sourceFlowID))
	}
	if slices.Contains(allowed, "*") || slices.Contains(allowed, sourceFlowID) {
		return nil
	}
	return errs.New(errs.KindForbidden, "flowconn.accept_denied",
		fmt.Sprintf("target flow %q does not accept handoffs from %q", targetFlowID, sourceFlowID))
}
