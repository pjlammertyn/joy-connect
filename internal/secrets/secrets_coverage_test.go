// SPDX-License-Identifier: MPL-2.0

package secrets

import (
	"context"
	"database/sql"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/rnd"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

type countdownRandSource struct {
	failOn int
	calls  int
}

func (c *countdownRandSource) Read(p []byte) (int, error) {
	c.calls++
	if c.calls == c.failOn {
		return 0, fmt.Errorf("injected rng failure on call %d", c.calls)
	}
	for i := range p {
		p[i] = byte(i + c.calls)
	}
	return len(p), nil
}

func (c *countdownRandSource) Bytes(n int) ([]byte, error) {
	c.calls++
	if c.calls == c.failOn {
		return nil, fmt.Errorf("injected rng failure on call %d", c.calls)
	}
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i + c.calls)
	}
	return b, nil
}

func (c *countdownRandSource) Uint64() (uint64, error)   { return 1, nil }
func (c *countdownRandSource) Float64() (float64, error) { return 0.5, nil }

func openCovSecretDB(t *testing.T) *sqlite.Store {
	t.Helper()
	db, err := sqlite.Open(context.Background(), sqlite.Options{
		Path:       filepath.Join(t.TempDir(), "secrets_cov.db"),
		Durability: sqlite.DurabilityFull,
		ReaderPool: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestKeyRingAndEnvelopeCoverage(t *testing.T) {
	k1 := testKey(1, 0x10)
	k1Alt := testKey(1, 0x99)
	k2 := testKey(2, 0x20)

	// NewKeyRing with active key repeated: same bytes succeeds, different bytes conflicts.
	ring, err := NewKeyRing(k1, k1)
	if err != nil {
		t.Fatalf("NewKeyRing with identical active repeat: %v", err)
	}
	if _, err := NewKeyRing(k1, k1Alt); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("expected key_id_conflict, got %v", err)
	}

	// addKeyIfAbsent id==0
	if _, err := ring.addKeyIfAbsent(MasterKey{ID: 0}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error for id 0, got %v", err)
	}

	// SetActive conflict
	if err := ring.SetActive(k1Alt); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("expected conflict on SetActive with different key bytes, got %v", err)
	}

	// removeKey: active key is retained; non-active key is removed and zeroed.
	if err := ring.AddKey(k2); err != nil {
		t.Fatal(err)
	}
	ring.removeKey(k1.ID)
	if _, ok := ring.Get(k1.ID); !ok {
		t.Fatal("active key must not be removed")
	}
	ring.removeKey(k2.ID)
	if _, ok := ring.Get(k2.ID); ok {
		t.Fatal("non-active key should have been removed")
	}

	// Encrypt error branches: wrap DEK failure (call 2) and value encrypt failure (call 3).
	if _, err := Encrypt("sec_a", []byte("val"), k1, &countdownRandSource{failOn: 2}); err == nil {
		t.Fatal("expected wrap failure on rng call 2")
	}
	if _, err := Encrypt("sec_a", []byte("val"), k1, &countdownRandSource{failOn: 3}); err == nil {
		t.Fatal("expected encrypt failure on rng call 3")
	}

	// Decrypt error branches: invalid name, unexpected DEK length.
	if _, err := Decrypt("bad name", Envelope{KeyID: 1}, ring); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected invalid name error, got %v", err)
	}
	shortDEK, err := sealGCM(k1.Key[:], []byte("too-short"), dekAAD(1, "sec_dek"), rnd.NewSeeded(1))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Decrypt("sec_dek", Envelope{KeyID: 1, WrappedDEK: shortDEK, Ciphertext: make([]byte, 40)}, ring); err == nil {
		t.Fatal("expected invalid_dek_size error")
	}

	// Rewrap error branches: invalid name, unknown key id, tampered wrapped DEK.
	env, err := Encrypt("sec_r", []byte("val"), k1, rnd.NewSeeded(2))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Rewrap("bad name", env, ring, k2, nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected invalid name error, got %v", err)
	}
	unknownEnv := env
	unknownEnv.KeyID = 77
	if _, err := Rewrap("sec_r", unknownEnv, ring, k2, nil); err == nil {
		t.Fatal("expected unknown_key_id error")
	}
	tamperedEnv := env
	tamperedEnv.WrappedDEK = append([]byte(nil), env.WrappedDEK...)
	tamperedEnv.WrappedDEK[len(tamperedEnv.WrappedDEK)-1] ^= 0xFF
	if _, err := Rewrap("sec_r", tamperedEnv, ring, k2, nil); err == nil {
		t.Fatal("expected secret_unwrap_failed error")
	}
}

func TestProviderCoverage(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	// FileProvider rejects non-regular file (directory).
	if _, err := (FileProvider{Path: dir}).Load(ctx); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected invalid_key_file_type for dir, got %v", err)
	}

	// FileProvider rejects oversized file (> 1 MiB).
	bigPath := filepath.Join(dir, "big.key")
	big := make([]byte, maxKeyFileBytes+1)
	if err := os.WriteFile(bigPath, big, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := (FileProvider{Path: bigPath}).Load(ctx); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected key_file_too_large, got %v", err)
	}

	// EnvProvider with Lookup == nil falls back to os.LookupEnv.
	const envName = "JOY_CONNECT_TEST_MASTER_KEY_COV"
	k := testKey(1, 0x42)
	t.Setenv(envName, base64.StdEncoding.EncodeToString(k.Key[:]))
	ring, err := (EnvProvider{VarName: envName}).Load(ctx)
	if err != nil {
		t.Fatalf("EnvProvider default lookup: %v", err)
	}
	if got := ring.Active(); got != k {
		t.Fatalf("unexpected key from EnvProvider: %+v", got)
	}
}

func TestStoreErrorBranchesCoverage(t *testing.T) {
	ctx := context.Background()
	db := openCovSecretDB(t)
	k1 := testKey(1, 0x11)
	k1Conflict := testKey(1, 0x88)
	k2 := testKey(2, 0x22)
	ring, err := NewKeyRing(k1)
	if err != nil {
		t.Fatal(err)
	}
	fc := clock.NewFake(time.Unix(1700000000, 0))
	st, err := NewStore(db, ring, fc, rnd.NewSeeded(9))
	if err != nil {
		t.Fatal(err)
	}

	// Validation errors on Put/Get/Delete.
	if err := st.Put(ctx, "bad name", []byte("v"), "", "u"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("Put invalid name: %v", err)
	}
	if _, err := st.Get(ctx, "bad name"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("Get invalid name: %v", err)
	}
	if err := st.Delete(ctx, "bad name"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("Delete invalid name: %v", err)
	}

	// Put encrypt error using failing rnd.Source.
	failStore, err := NewStore(db, ring, fc, failingRandSource{})
	if err != nil {
		t.Fatal(err)
	}
	if err := failStore.Put(ctx, "valid_name", []byte("v"), "", "u"); err == nil {
		t.Fatal("expected Put encrypt error")
	}

	// Rekey conflict when newMaster.ID matches existing key with different material.
	if _, err := st.Rekey(ctx, k1Conflict, "u"); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("expected Rekey conflict, got %v", err)
	}

	// Seed a valid secret then make Rekey fail during Rewrap (unknown key_id in DB) and verify rollback removes k2.
	if err := st.Put(ctx, "sec_one", []byte("secret-val"), "desc", "u"); err != nil {
		t.Fatal(err)
	}
	if err := db.Submit(ctx, sqlite.Unit{
		Flow: "_test",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `UPDATE secrets SET key_id = 999 WHERE name = 'sec_one'`)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Rekey(ctx, k2, "u"); err == nil {
		t.Fatal("expected Rekey failure for unknown key_id row")
	}
	if _, ok := ring.Get(k2.ID); ok {
		t.Fatal("expected failed Rekey to remove newly added k2 from ring")
	}

	// Fix key_id back, add a failing UPDATE trigger to hit rekey_update_failed.
	db2 := openCovSecretDB(t)
	ring2, err := NewKeyRing(k1)
	if err != nil {
		t.Fatal(err)
	}
	st2, err := NewStore(db2, ring2, fc, rnd.NewSeeded(3))
	if err != nil {
		t.Fatal(err)
	}
	if err := st2.Put(ctx, "sec_two", []byte("v"), "", "u"); err != nil {
		t.Fatal(err)
	}
	if err := db2.Submit(ctx, sqlite.Unit{
		Flow: "_test",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `CREATE TRIGGER block_secret_update BEFORE UPDATE ON secrets BEGIN SELECT RAISE(ABORT, 'blocked'); END`)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st2.Rekey(ctx, k2, "u"); err == nil {
		t.Fatal("expected Rekey update failure from trigger")
	}
	if _, ok := ring2.Get(k2.ID); ok {
		t.Fatal("expected failed Rekey update to remove k2 from ring")
	}

	// Trigger List scan failure and Rekey scan failure by inserting a row with NULL description / NULL wrapped_dek?
	// Use a fresh table replacement with text in integer column to force Scan error cleanly.
	db3 := openCovSecretDB(t)
	ring3, err := NewKeyRing(k1)
	if err != nil {
		t.Fatal(err)
	}
	st3, err := NewStore(db3, ring3, fc, rnd.NewSeeded(4))
	if err != nil {
		t.Fatal(err)
	}
	if err := db3.Submit(ctx, sqlite.Unit{
		Flow: "_test",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `DROP TABLE secrets`); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `CREATE TABLE secrets (name TEXT, key_id TEXT, wrapped_dek BLOB, ciphertext BLOB, description TEXT, created_at_ns TEXT, updated_at_ns TEXT, updated_by TEXT)`); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `INSERT INTO secrets VALUES ('bad', 'not-an-int', X'01', X'02', 'd', 'bad', 'bad', 'u')`)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st3.List(ctx); err == nil {
		t.Fatal("expected List scan failure")
	}
	if _, err := st3.Rekey(ctx, k2, "u"); err == nil {
		t.Fatal("expected Rekey scan failure")
	}

	// Drop table to hit Put exec, Delete exec, and Rekey query errors.
	if err := db3.Submit(ctx, sqlite.Unit{
		Flow: "_test",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `DROP TABLE secrets`)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := st3.Put(ctx, "sec_x", []byte("v"), "", "u"); err == nil {
		t.Fatal("expected Put exec error on missing table")
	}
	if err := st3.Delete(ctx, "sec_x"); err == nil {
		t.Fatal("expected Delete exec error on missing table")
	}
	if _, err := st3.Rekey(ctx, k2, "u"); err == nil {
		t.Fatal("expected Rekey query error on missing table")
	}
}
