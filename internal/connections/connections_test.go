// SPDX-License-Identifier: MPL-2.0

package connections

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func openConnDB(t *testing.T) *sqlite.Store {
	t.Helper()
	ctx := context.Background()
	st, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(t.TempDir(), "conn.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clock.Real(),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if err := st.Submit(ctx, sqlite.Unit{
		Flow: "seed",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx,
				`INSERT INTO flows(id, name, definition_json, definition_hash, created_at_ns, updated_at_ns) VALUES ('flow-1', 'ADT In', '{}', 'h1', 1, 1)`,
			)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}
	return st
}

func TestValidateRejectsPlaintextSecretsAndBadInputs(t *testing.T) {
	bad := []Profile{
		{Name: "INVALID", Kind: KindHTTP, Config: map[string]any{"base_url": "https://api.example.org"}},
		{Name: "p1", Kind: Kind("bogus"), Config: map[string]any{}},
		{Name: "p2", Kind: KindHTTP, Config: nil},
		{Name: "p3", Kind: KindHTTP, Config: map[string]any{"base_url": "https://api.example.org", "password": "raw-password"}},
		{Name: "p4", Kind: KindHTTP, Config: map[string]any{"base_url": "https://api.example.org", "auth": map[string]any{"bearer_token": "raw"}}},
		{Name: "p5", Kind: KindDB, Config: map[string]any{"driver": "oracle"}},
		{Name: "p6", Kind: KindDB, Config: map[string]any{"driver": "postgres"}},
		{Name: "p7", Kind: KindDB, Config: map[string]any{"driver": "sqlite"}},
		{Name: "p8", Kind: KindHTTP, Config: map[string]any{"base_url": "ftp://example.org"}},
		{Name: "p9", Kind: KindSMTP, Config: map[string]any{}},
		{Name: "p10", Kind: KindDICOMAE, Config: map[string]any{"host": "pacs.local"}},
		{Name: "p11", Kind: KindFile, Config: map[string]any{}},
	}
	for _, p := range bad {
		if err := Validate(p); !errs.HasKind(err, errs.KindValidation) {
			t.Fatalf("expected validation error for %+v, got %v", p, err)
		}
	}

	ok := Profile{
		Name:    "hisdb",
		Kind:    KindDB,
		Enabled: true,
		Config: map[string]any{
			"driver":       "postgres",
			"host":         "db.internal",
			"database":     "his",
			"password_ref": "hisdb_pass",
			"password":     "secret:hisdb_pass",
			"read_only":    false,
		},
	}
	if err := Validate(ok); err != nil {
		t.Fatalf("expected valid profile, got %v", err)
	}
}

func TestStoreCRUDGrantsAuthorizeAndProbe(t *testing.T) {
	ctx := context.Background()
	db := openConnDB(t)
	if _, err := NewStore(nil, nil, nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error on nil db")
	}
	st, err := NewStore(db, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	p, err := st.UpsertProfile(ctx, Profile{
		Name:        "hisdb",
		Kind:        KindDB,
		Description: "HIS PostgreSQL",
		Enabled:     true,
		UpdatedBy:   "admin",
		Config:      map[string]any{"driver": "postgres", "host": "db.internal", "database": "his", "read_only": true},
	})
	if err != nil || p.Revision != 1 {
		t.Fatalf("UpsertProfile insert = (%+v, %v)", p, err)
	}

	p.Config["read_only"] = false
	p2, err := st.UpsertProfile(ctx, p)
	if err != nil || p2.Revision != 2 {
		t.Fatalf("UpsertProfile update = (%+v, %v)", p2, err)
	}

	list, err := st.ListProfiles(ctx)
	if err != nil || len(list) != 1 {
		t.Fatalf("ListProfiles = (%d, %v)", len(list), err)
	}

	// Authorize fails before grant exists.
	if _, err := st.Authorize(ctx, "flow-1", "hisdb", "read"); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected missing grant denial, got %v", err)
	}

	g, err := st.UpsertGrant(ctx, "flow-1", "hisdb", []string{"read", "write", "read"})
	if err != nil || len(g.Capabilities) != 2 {
		t.Fatalf("UpsertGrant = (%+v, %v)", g, err)
	}

	// Fails while pending approval.
	if _, err := st.Authorize(ctx, "flow-1", "hisdb", "read"); !errs.HasKind(err, errs.KindGrantPending) {
		t.Fatalf("expected pending grant denial, got %v", err)
	}

	g, err = st.ApproveGrant(ctx, g.ID, "secadmin")
	if err != nil || g.ApprovedBy != "secadmin" {
		t.Fatalf("ApproveGrant = (%+v, %v)", g, err)
	}

	if _, err := st.Authorize(ctx, "flow-1", "hisdb", "write"); err != nil {
		t.Fatalf("Authorize write failed: %v", err)
	}
	if _, err := st.Authorize(ctx, "flow-1", "hisdb", "ddl"); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected ddl capability denied, got %v", err)
	}

	grants, err := st.ListGrants(ctx, "flow-1", "hisdb")
	if err != nil || len(grants) != 1 {
		t.Fatalf("ListGrants = (%d, %v)", len(grants), err)
	}

	// Updating grant clears approval.
	g, err = st.UpsertGrant(ctx, "flow-1", "hisdb", []string{"read"})
	if err != nil || g.ApprovedBy != "" {
		t.Fatalf("expected UpsertGrant to clear approval, got %+v %v", g, err)
	}

	// TestProfile nil and custom prober.
	if res, err := st.TestProfile(ctx, "hisdb", nil); err != nil || !res.OK {
		t.Fatalf("TestProfile nil prober = (%+v, %v)", res, err)
	}
	res, err := st.TestProfile(ctx, "hisdb", ProbeFunc(func(ctx context.Context, prof Profile) (TestResult, error) {
		return TestResult{OK: true, Message: "SELECT 1 ok", Details: map[string]string{"tls": "1.3"}}, nil
	}))
	if err != nil || !res.OK || res.Message != "SELECT 1 ok" {
		t.Fatalf("TestProfile custom = (%+v, %v)", res, err)
	}

	// Disabled profile rejects Authorize & returns OK=false in TestProfile.
	p2.Enabled = false
	if _, err := st.UpsertProfile(ctx, p2); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Authorize(ctx, "flow-1", "hisdb", "read"); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected disabled profile permission denial, got %v", err)
	}
	if res, err := st.TestProfile(ctx, "hisdb", nil); err != nil || res.OK {
		t.Fatalf("expected disabled TestProfile OK=false, got (%+v, %v)", res, err)
	}

	if err := st.DeleteGrant(ctx, g.ID); err != nil {
		t.Fatalf("DeleteGrant: %v", err)
	}
	if err := st.DeleteProfile(ctx, "hisdb"); err != nil {
		t.Fatalf("DeleteProfile: %v", err)
	}
	if _, err := st.GetProfile(ctx, "hisdb"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected NotFound after DeleteProfile, got %v", err)
	}
	if err := st.DeleteProfile(ctx, "hisdb"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected NotFound DeleteProfile, got %v", err)
	}
	if err := st.DeleteGrant(ctx, "missing"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected NotFound DeleteGrant, got %v", err)
	}
	if _, err := st.ApproveGrant(ctx, "missing", "admin"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected NotFound ApproveGrant, got %v", err)
	}
	if _, err := st.UpsertGrant(ctx, "", "hisdb", []string{"read"}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatal("expected invalid grant flow validation")
	}
	if _, err := st.UpsertGrant(ctx, "flow-1", "hisdb", nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatal("expected empty caps validation")
	}
	// Read-only DB blocks write even when grant allows write
	_, _ = st.UpsertProfile(ctx, Profile{
		Name:    "ro_db",
		Kind:    KindDB,
		Enabled: true,
		Config:  map[string]any{"driver": "sqlite", "database": ":memory:", "read_only": true},
	})
	gRO, _ := st.UpsertGrant(ctx, "flow-1", "ro_db", []string{"read", "write"})
	_, _ = st.ApproveGrant(ctx, gRO.ID, "sec")
	if _, err := st.Authorize(ctx, "flow-1", "ro_db", "write"); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected read_only DB write block, got %v", err)
	}
	// Failing prober returns OK=false
	resFail, err := st.TestProfile(ctx, "ro_db", ProbeFunc(func(context.Context, Profile) (TestResult, error) {
		return TestResult{}, errs.New(errs.KindBusy, "timeout", "ping timeout")
	}))
	if err == nil || resFail.OK {
		t.Fatalf("expected failed probe result, got (%+v, %v)", resFail, err)
	}
}
