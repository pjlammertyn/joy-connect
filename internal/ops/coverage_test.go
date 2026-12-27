// SPDX-License-Identifier: MPL-2.0

package ops

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func TestAlertEvalRuleAndDefaultsCoverage(t *testing.T) {
	ctx, db, clk, _, _ := openOpsTestEnv(t)

	// Default clk, idg, httpClient branches in NewAlertStore.
	as, err := NewAlertStore(db, nil, nil, nil)
	if err != nil {
		t.Fatalf("NewAlertStore defaults: %v", err)
	}
	if _, err := as.ListRules(ctx); err != nil {
		t.Fatalf("ListRules: %v", err)
	}
	if _, err := as.ListEvents(ctx, "", "", 0); err != nil {
		t.Fatalf("ListEvents default limit: %v", err)
	}
	if _, err := as.ListEvents(ctx, AlertStatusOpen, "f1", 9999); err != nil {
		t.Fatalf("ListEvents clamped limit: %v", err)
	}

	// Negative cooldown clamped to 0, invalid webhook URL rejected.
	if _, err := as.CreateRule(ctx, CreateRuleInput{
		Name:          "bad_hook",
		ConditionType: CondErrorCount,
		WebhookURL:    "http://insecure.example.org/hook",
	}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected webhook validation error, got %v", err)
	}
	if _, err := as.CreateRule(ctx, CreateRuleInput{
		Name:            "neg_cd",
		ConditionType:   CondErrorCount,
		CooldownSeconds: -5,
	}); err != nil {
		t.Fatalf("CreateRule negative cooldown: %v", err)
	}

	// dispatchWebhook early return on invalid URL.
	as.dispatchWebhook(ctx, "http://bad.example.org", AlertEvent{ID: "e1"})

	// dispatchWebhook success with custom client.
	called := false
	cli := &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		called = true
		rec := httptest.NewRecorder()
		rec.WriteHeader(http.StatusOK)
		return rec.Result(), nil
	})}
	as2, err := NewAlertStore(db, clk, nil, cli)
	if err != nil {
		t.Fatal(err)
	}
	as2.dispatchWebhook(ctx, "https://example.org/hook", AlertEvent{ID: "e2"})
	if !called {
		t.Fatal("expected webhook roundtrip to be called")
	}

	// Exercise all evalRule branches.
	tests := []struct {
		name     string
		rule     AlertRule
		snap     AlertMetricsSnapshot
		wantFire bool
		wantFlow string
		wantVal  int64
	}{
		{
			name:     "error_count specific flow below threshold",
			rule:     AlertRule{ConditionType: CondErrorCount, FlowID: "f1", Threshold: 5},
			snap:     AlertMetricsSnapshot{ErrorCounts: map[string]int64{"f1": 2}},
			wantFire: false,
		},
		{
			name:     "error_count any flow picks max",
			rule:     AlertRule{ConditionType: CondErrorCount, Threshold: 3},
			snap:     AlertMetricsSnapshot{ErrorCounts: map[string]int64{"a": 3, "b": 7}},
			wantFire: true, wantFlow: "b", wantVal: 7,
		},
		{
			name:     "queue_depth specific flow triggered",
			rule:     AlertRule{ConditionType: CondQueueDepth, FlowID: "q1", Threshold: 4},
			snap:     AlertMetricsSnapshot{QueueDepths: map[string]int64{"q1": 10}},
			wantFire: true, wantFlow: "q1", wantVal: 10,
		},
		{
			name:     "queue_depth specific flow below threshold",
			rule:     AlertRule{ConditionType: CondQueueDepth, FlowID: "q1", Threshold: 4},
			snap:     AlertMetricsSnapshot{QueueDepths: map[string]int64{"q1": 1}},
			wantFire: false,
		},
		{
			name:     "flow_degraded specific flow degraded",
			rule:     AlertRule{ConditionType: CondFlowDegraded, FlowID: "d1"},
			snap:     AlertMetricsSnapshot{DegradedFlows: map[string]bool{"d1": true}},
			wantFire: true, wantFlow: "d1", wantVal: 1,
		},
		{
			name:     "flow_degraded specific flow healthy",
			rule:     AlertRule{ConditionType: CondFlowDegraded, FlowID: "d1"},
			snap:     AlertMetricsSnapshot{DegradedFlows: map[string]bool{"d1": false}},
			wantFire: false,
		},
		{
			name:     "storage_bytes below threshold",
			rule:     AlertRule{ConditionType: CondStorageBytes, Threshold: 100},
			snap:     AlertMetricsSnapshot{StorageBytes: 50},
			wantFire: false,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fired, flow, val, _ := evalRule(tc.rule, tc.snap)
			if fired != tc.wantFire || flow != tc.wantFlow || val != tc.wantVal {
				t.Fatalf("evalRule = (%v, %q, %d), want (%v, %q, %d)", fired, flow, val, tc.wantFire, tc.wantFlow, tc.wantVal)
			}
		})
	}
}

func TestApprovalConsumeAndDefaultsCoverage(t *testing.T) {
	ctx, db, clk, _, _ := openOpsTestEnv(t)

	// Default clk & idg branches in NewApprovalStore.
	stDefault, err := NewApprovalStore(db, nil, nil, nil)
	if err != nil {
		t.Fatalf("NewApprovalStore defaults: %v", err)
	}
	if _, err := stDefault.List(ctx, "", 0); err != nil {
		t.Fatalf("List default limit: %v", err)
	}
	if _, err := stDefault.List(ctx, ApprovalPending, 9999); err != nil {
		t.Fatalf("List filtered clamped limit: %v", err)
	}

	st, err := NewApprovalStore(db, clk, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Empty ID & missing ID.
	if _, err := st.Consume(ctx, "  ", "act", "rk", "rid", ""); err == nil || !strings.Contains(err.Error(), "approval_required") {
		t.Fatalf("expected approval_required, got %v", err)
	}
	if _, err := st.Consume(ctx, "does-not-exist", "act", "rk", "rid", ""); err == nil || !strings.Contains(err.Error(), "approval_not_found") {
		t.Fatalf("expected approval_not_found, got %v", err)
	}

	// Create pending request -> Consume fails with approval_not_approved.
	pending, err := st.Create(ctx, CreateApprovalInput{
		Action:       "library:publish",
		ResourceKind: "library",
		ResourceID:   "lib-9",
		PayloadJSON:  `{"v":1}`,
		RequestedBy:  "alice",
		TTL:          10 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Consume(ctx, pending.ID, "library:publish", "library", "lib-9", pending.PayloadSHA256); err == nil || !strings.Contains(err.Error(), "approval_not_approved") {
		t.Fatalf("expected approval_not_approved, got %v", err)
	}

	// Approve it and test mismatches.
	if _, err := st.Decide(ctx, pending.ID, "bob", true, "ok"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Consume(ctx, pending.ID, "wrong:action", "library", "lib-9", pending.PayloadSHA256); err == nil || !strings.Contains(err.Error(), "approval_action_mismatch") {
		t.Fatalf("expected approval_action_mismatch, got %v", err)
	}
	if _, err := st.Consume(ctx, pending.ID, "library:publish", "wrong_kind", "lib-9", pending.PayloadSHA256); err == nil || !strings.Contains(err.Error(), "approval_resource_mismatch") {
		t.Fatalf("expected resource_kind mismatch, got %v", err)
	}
	if _, err := st.Consume(ctx, pending.ID, "library:publish", "library", "wrong-id", pending.PayloadSHA256); err == nil || !strings.Contains(err.Error(), "approval_resource_mismatch") {
		t.Fatalf("expected resource_id mismatch, got %v", err)
	}
	if _, err := st.Consume(ctx, pending.ID, "library:publish", "library", "lib-9", "deadbeef"); err == nil || !strings.Contains(err.Error(), "approval_payload_mismatch") {
		t.Fatalf("expected approval_payload_mismatch, got %v", err)
	}

	// Consume succeeds, then second Consume fails with approval_already_consumed.
	if _, err := st.Consume(ctx, pending.ID, "library:publish", "library", "lib-9", pending.PayloadSHA256); err != nil {
		t.Fatalf("Consume valid: %v", err)
	}
	if _, err := st.Consume(ctx, pending.ID, "library:publish", "library", "lib-9", pending.PayloadSHA256); err == nil || !strings.Contains(err.Error(), "approval_already_consumed") {
		t.Fatalf("expected approval_already_consumed, got %v", err)
	}

	// Expired approved request -> approval_expired.
	expApp, err := st.Create(ctx, CreateApprovalInput{
		Action:      "message:erase",
		RequestedBy: "alice",
		TTL:         5 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Decide(ctx, expApp.ID, "bob", true, "ok"); err != nil {
		t.Fatal(err)
	}
	clk.Advance(10 * time.Minute)
	if _, err := st.Consume(ctx, expApp.ID, "message:erase", "", "", ""); err == nil || !strings.Contains(err.Error(), "approval_expired") {
		t.Fatalf("expected approval_expired, got %v", err)
	}

	// Self-approved row inserted directly -> self_approval_forbidden.
	nowNs := clk.Now().UnixNano()
	if err := db.Submit(ctx, sqlite.Unit{
		Flow: "seed",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `
				INSERT INTO approval_requests(
					id, action, resource_kind, resource_id, payload_json, payload_sha256, reason, status,
					requested_by, decided_by, decision_note, created_at, expires_at, decided_at, consumed_at_ns
				) VALUES ('self-id', 'act', 'global', '', '{}', '', '', 'approved', 'alice', 'alice', '', ?, ?, ?, 0)`,
				nowNs, nowNs+int64(time.Hour), nowNs)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Consume(ctx, "self-id", "act", "", "", ""); err == nil || !strings.Contains(err.Error(), "self_approval_forbidden") {
		t.Fatalf("expected self_approval_forbidden, got %v", err)
	}
}
