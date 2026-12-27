// SPDX-License-Identifier: MPL-2.0

package ops

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

func TestSecurityApprovalsConsumeAndAlertWebhookSSRF(t *testing.T) {
	ctx, db, clk, idg, aud := openOpsTestEnv(t)

	// H-4: payload_sha256 + atomic single-use Consume.
	st, err := NewApprovalStore(db, clk, idg, aud)
	if err != nil {
		t.Fatal(err)
	}
	payload := `{"target":"prod"}`
	req, err := st.Create(ctx, CreateApprovalInput{
		Action:       "secrets:write",
		ResourceKind: "config",
		ResourceID:   "s1",
		PayloadJSON:  payload,
		RequestedBy:  "alice",
	})
	if err != nil {
		t.Fatal(err)
	}
	wantHash := PayloadSHA256([]byte(payload))
	if req.PayloadSHA256 != wantHash {
		t.Fatalf("payload_sha256 = %q, want %q", req.PayloadSHA256, wantHash)
	}
	if _, err := st.Consume(ctx, req.ID, "secrets:write", "config", "s1", wantHash); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("unapproved Consume err = %v, want Forbidden", err)
	}
	if _, err := st.Decide(ctx, req.ID, "bob", true, "approved"); err != nil {
		t.Fatal(err)
	}
	// Wrong payload hash rejected.
	if _, err := st.Consume(ctx, req.ID, "secrets:write", "config", "s1", PayloadSHA256([]byte(`{"target":"other"}`))); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("mismatched payload Consume err = %v, want Forbidden", err)
	}
	// Valid Consume succeeds once, second Consume returns Conflict.
	consumed, err := st.Consume(ctx, req.ID, "secrets:write", "config", "s1", wantHash)
	if err != nil || consumed.ConsumedAt == 0 {
		t.Fatalf("Consume = (%+v, %v)", consumed, err)
	}
	if _, err := st.Consume(ctx, req.ID, "secrets:write", "config", "s1", wantHash); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("reused Consume err = %v, want Conflict", err)
	}

	// Expiry check on Consume.
	expReq, _ := st.Create(ctx, CreateApprovalInput{
		Action: "secrets:write", RequestedBy: "alice", TTL: time.Minute,
	})
	_, _ = st.Decide(ctx, expReq.ID, "bob", true, "ok")
	clk.Advance(2 * time.Minute)
	if _, err := st.Consume(ctx, expReq.ID, "secrets:write", "", "", ""); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("expired Consume err = %v, want Conflict", err)
	}

	// H-24: Reject insecure/userinfo/invalid webhook URLs and cap body drain.
	as, err := NewAlertStore(db, clk, idg, &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			rec.WriteHeader(http.StatusOK)
			_, _ = rec.Write([]byte(strings.Repeat("x", 16384)))
			return rec.Result(), nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, badURL := range []string{
		"http://internal.service/hook",
		"http://169.254.169.254/latest/meta-data/",
		"https://user:pass@example.org/hook",
		"ftp://example.org/hook",
		"://invalid",
	} {
		if _, err := as.CreateRule(ctx, CreateRuleInput{
			Name: "bad_" + badURL, ConditionType: CondErrorCount, WebhookURL: badURL,
		}); !errs.HasKind(err, errs.KindValidation) {
			t.Fatalf("expected validation error for webhook URL %q, got %v", badURL, err)
		}
	}
	if _, err := NewAlertStore(db, clk, idg, nil); err != nil {
		t.Fatalf("NewAlertStore default httpx client: %v", err)
	}
}
