// SPDX-License-Identifier: MPL-2.0

package ops

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/audit"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func openOpsTestEnv(t *testing.T) (context.Context, *sqlite.Store, *clock.Fake, *ids.Generator, *audit.Store) {
	t.Helper()
	ctx := context.Background()
	clk := clock.NewFake(time.Unix(1700000000, 0))
	idg := ids.NewGenerator(clk, nil)
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(t.TempDir(), "ops.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	aud, err := audit.Open(ctx, audit.Options{
		DBPath:     filepath.Join(t.TempDir(), "ops_audit.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = aud.Close() })
	return ctx, db, clk, idg, aud
}

func TestApprovalStoreFourEyesAndExpiry(t *testing.T) {
	ctx, db, clk, idg, aud := openOpsTestEnv(t)
	if _, err := NewApprovalStore(nil, clk, idg, aud); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error on nil db")
	}
	st, err := NewApprovalStore(db, clk, idg, aud)
	if err != nil {
		t.Fatal(err)
	}

	secCfg := config.SecurityConfig{FourEyes: []string{"library:publish", "message:erase"}}
	if !RequiresFourEyes(secCfg, "library:publish") || RequiresFourEyes(secCfg, "flow:read") || RequiresFourEyes(secCfg, "") {
		t.Fatalf("RequiresFourEyes mismatch")
	}

	// Validation errors
	if _, err := st.Create(ctx, CreateApprovalInput{RequestedBy: "alice"}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("missing action err = %v", err)
	}
	if _, err := st.Create(ctx, CreateApprovalInput{Action: "library:publish"}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("missing requested_by err = %v", err)
	}

	req, err := st.Create(ctx, CreateApprovalInput{
		Action:       "library:publish",
		ResourceKind: "library",
		ResourceID:   "lib-1",
		Reason:       "promote hotfix",
		RequestedBy:  "alice",
	})
	if err != nil || req.Status != ApprovalPending {
		t.Fatalf("Create = (%+v, %v)", req, err)
	}

	// Self-approval MUST fail with KindForbidden (four-eyes invariant)
	if _, err := st.Decide(ctx, req.ID, "alice", true, "self-ok"); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("self-approval err = %v, want KindForbidden", err)
	}

	// Approval by second principal succeeds
	decided, err := st.Decide(ctx, req.ID, "bob", true, "LGTM")
	if err != nil || decided.Status != ApprovalApproved || decided.DecidedBy != "bob" {
		t.Fatalf("Decide approve = (%+v, %v)", decided, err)
	}

	// Double decision rejected with Conflict
	if _, err := st.Decide(ctx, req.ID, "charlie", false, "late"); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("double decide err = %v, want KindConflict", err)
	}

	// Expiry enforcement
	expReq, err := st.Create(ctx, CreateApprovalInput{
		Action:      "message:erase",
		RequestedBy: "alice",
		TTL:         5 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	clk.Advance(10 * time.Minute)
	if _, err := st.Decide(ctx, expReq.ID, "bob", false, "expired"); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("expired decide err = %v, want KindConflict", err)
	}
	got, err := st.Get(ctx, expReq.ID)
	if err != nil || got.Status != ApprovalExpired {
		t.Fatalf("Get expired = (%+v, %v)", got, err)
	}
	if _, err := st.Get(ctx, "missing"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("Get missing err = %v", err)
	}
	list, err := st.List(ctx, "", 50)
	if err != nil || len(list) != 2 {
		t.Fatalf("List = (%d, %v)", len(list), err)
	}
	if _, err := st.Decide(ctx, "missing", "bob", true, ""); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("Decide missing = %v", err)
	}
	if _, err := st.Decide(ctx, req.ID, "", true, ""); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("Decide empty actor = %v", err)
	}
}

func TestAlertStoreRulesEvaluatorCooldownAndWebhook(t *testing.T) {
	ctx, db, clk, idg, _ := openOpsTestEnv(t)
	if _, err := NewAlertStore(nil, clk, idg, nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error on nil db")
	}

	var webhookPayloads []AlertEvent
	cli := &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			var ev AlertEvent
			if err := json.NewDecoder(req.Body).Decode(&ev); err != nil {
				rec.WriteHeader(http.StatusBadRequest)
				return rec.Result(), nil
			}
			webhookPayloads = append(webhookPayloads, ev)
			rec.WriteHeader(http.StatusOK)
			return rec.Result(), nil
		}),
	}

	as, err := NewAlertStore(db, clk, idg, cli)
	if err != nil {
		t.Fatal(err)
	}

	// Validation
	if _, err := as.CreateRule(ctx, CreateRuleInput{Name: "bad", ConditionType: "nope"}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("bad condition_type err = %v", err)
	}

	rErr, err := as.CreateRule(ctx, CreateRuleInput{
		Name:            "high_errors",
		FlowID:          "f1",
		ConditionType:   CondErrorCount,
		Threshold:       3,
		CooldownSeconds: 60,
		Severity:        SeverityCritical,
		WebhookURL:      "https://webhook.example.org/alert",
		CreatedBy:       "admin",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Duplicate rule name -> Conflict
	if _, err := as.CreateRule(ctx, CreateRuleInput{Name: "high_errors", ConditionType: CondErrorCount, Threshold: 1}); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("dup rule err = %v", err)
	}

	rQueue, _ := as.CreateRule(ctx, CreateRuleInput{Name: "queue_backlog", ConditionType: CondQueueDepth, Threshold: 5})
	_, _ = as.CreateRule(ctx, CreateRuleInput{Name: "degraded", ConditionType: CondFlowDegraded})
	_, _ = as.CreateRule(ctx, CreateRuleInput{Name: "storage_high", ConditionType: CondStorageBytes, Threshold: 1000})

	snap := AlertMetricsSnapshot{
		ErrorCounts:   map[string]int64{"f1": 4},
		QueueDepths:   map[string]int64{"f2": 7},
		DegradedFlows: map[string]bool{"f3": true},
		StorageBytes:  2048,
	}
	fired, err := as.Evaluate(ctx, snap)
	if err != nil || len(fired) != 4 {
		t.Fatalf("Evaluate #1 = (%d, %v), want 4", len(fired), err)
	}
	if len(webhookPayloads) != 1 || webhookPayloads[0].RuleName != "high_errors" {
		t.Fatalf("webhook payloads = %+v", webhookPayloads)
	}

	// Within cooldown: rErr (60s cooldown) must NOT re-fire
	clk.Advance(10 * time.Second)
	fired2, err := as.Evaluate(ctx, AlertMetricsSnapshot{ErrorCounts: map[string]int64{"f1": 9}})
	if err != nil || len(fired2) != 0 {
		t.Fatalf("Evaluate within cooldown = (%d, %v), want 0", len(fired2), err)
	}

	// Past cooldown -> fires again
	clk.Advance(60 * time.Second)
	fired3, err := as.Evaluate(ctx, AlertMetricsSnapshot{ErrorCounts: map[string]int64{"f1": 9}})
	if err != nil || len(fired3) != 1 {
		t.Fatalf("Evaluate after cooldown = (%d, %v), want 1", len(fired3), err)
	}

	// List & Ack events
	events, err := as.ListEvents(ctx, AlertStatusOpen, "f1", 50)
	if err != nil || len(events) != 2 {
		t.Fatalf("ListEvents = (%d, %v)", len(events), err)
	}
	acked, err := as.AckEvent(ctx, events[0].ID, "ops1")
	if err != nil || acked.Status != AlertStatusAcked || acked.AckedBy != "ops1" {
		t.Fatalf("AckEvent = (%+v, %v)", acked, err)
	}

	if got, err := as.GetRule(ctx, rErr.ID); err != nil || got.Name != "high_errors" {
		t.Fatalf("GetRule = (%+v, %v)", got, err)
	}
	if _, err := as.GetRule(ctx, "missing"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("GetRule missing = %v", err)
	}
	if err := as.DeleteRule(ctx, "missing"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("DeleteRule missing = %v", err)
	}
	if _, err := as.AckEvent(ctx, "missing", "ops1"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("AckEvent missing = %v", err)
	}
	if _, err := as.AckEvent(ctx, events[0].ID, ""); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("AckEvent empty actor = %v", err)
	}
	if _, err := as.CreateRule(ctx, CreateRuleInput{Name: "", ConditionType: CondErrorCount}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("empty name = %v", err)
	}
	if _, err := as.CreateRule(ctx, CreateRuleInput{Name: "s", ConditionType: CondErrorCount, Severity: "bogus"}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("bad severity = %v", err)
	}
	if _, err := as.CreateRule(ctx, CreateRuleInput{Name: "neg", ConditionType: CondErrorCount, Threshold: -1}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("neg threshold = %v", err)
	}
	if err := as.DeleteRule(ctx, rQueue.ID); err != nil {
		t.Fatalf("DeleteRule: %v", err)
	}
	disabled := false
	_, _ = as.CreateRule(ctx, CreateRuleInput{Name: "disabled_rule", ConditionType: CondQueueDepth, Threshold: 99999, Enabled: &disabled})
	if firedDis, err := as.Evaluate(ctx, AlertMetricsSnapshot{QueueDepths: map[string]int64{"f_dis": 100000}}); err != nil || len(firedDis) != 0 {
		t.Fatalf("expected disabled rule not to fire, got %+v %v", firedDis, err)
	}
}
