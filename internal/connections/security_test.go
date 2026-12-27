// SPDX-License-Identifier: MPL-2.0

package connections

import (
	"context"
	"strings"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/logging"
)

func TestSecurityGrantSelfApprovalAndSecretValidation(t *testing.T) {
	ctx := context.Background()
	db := openConnDB(t)
	st, err := NewStore(db, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	// H-4: Grant self-approval blocked when requested_by matches approver.
	if _, err := st.UpsertProfile(ctx, Profile{
		Name:   "p1",
		Kind:   KindHTTP,
		Config: map[string]any{"base_url": "https://api.example.org"},
	}); err != nil {
		t.Fatal(err)
	}
	g, err := st.UpsertGrantBy(ctx, "flow-1", "p1", []string{"read"}, "user-alice")
	if err != nil || g.RequestedBy != "user-alice" {
		t.Fatalf("UpsertGrantBy = (%+v, %v)", g, err)
	}
	if _, err := st.ApproveGrant(ctx, g.ID, "user-alice"); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected self-approval forbidden, got %v", err)
	}
	if approved, err := st.ApproveGrant(ctx, g.ID, "user-bob"); err != nil || approved.ApprovedBy != "user-bob" {
		t.Fatalf("distinct ApproveGrant = (%+v, %v)", approved, err)
	}

	// L-4: Expanded plaintext secret detection + URL userinfo rejection.
	for _, p := range []Profile{
		{Name: "s1", Kind: KindHTTP, Config: map[string]any{"base_url": "https://user:pass@api.example.org"}},
		{Name: "s2", Kind: KindDB, Config: map[string]any{"driver": "postgres", "host": "db", "db_passwd": "hunter2"}},
		{Name: "s3", Kind: KindHTTP, Config: map[string]any{"base_url": "https://api.example.org", "custom_api_key": "raw-key"}},
		{Name: "s4", Kind: KindHTTP, Config: map[string]any{"base_url": "https://api.example.org", "oauth_credential": "raw"}},
		{Name: "s5", Kind: KindHTTP, Config: map[string]any{"base_url": "https://api.example.org", "session_cookie": "sid=1"}},
	} {
		if err := Validate(p); !errs.HasKind(err, errs.KindValidation) {
			t.Fatalf("expected plaintext secret rejection for %s, got %v", p.Name, err)
		}
	}

	// Defensive Redacted() masks suspicious values & URL userinfo while keeping secret: refs.
	dirty := Profile{
		Name: "dirty",
		Kind: KindHTTP,
		Config: map[string]any{
			"base_url":       "https://user:secretpass@api.example.org/v1",
			"custom_api_key": "leaked-key",
			"token":          "secret:tok_ref",
			"password_ref":   "pg_pw",
		},
	}
	clean := dirty.Redacted()
	if strings.Contains(clean.Config["base_url"].(string), "secretpass") {
		t.Fatalf("URL userinfo password not redacted: %q", clean.Config["base_url"])
	}
	if clean.Config["custom_api_key"] != logging.RedactedValue {
		t.Fatalf("custom_api_key not redacted: %v", clean.Config["custom_api_key"])
	}
	if clean.Config["token"] != "secret:tok_ref" || clean.Config["password_ref"] != "pg_pw" {
		t.Fatalf("safe secret refs unexpectedly redacted: %+v", clean.Config)
	}
}
