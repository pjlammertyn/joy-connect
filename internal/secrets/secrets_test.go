// SPDX-License-Identifier: MPL-2.0

package secrets

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/logging"
	"github.com/pjlammertyn/joy-connect/internal/rnd"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func testKey(id uint32, fill byte) MasterKey {
	mk := MasterKey{ID: id}
	for i := range mk.Key {
		mk.Key[i] = fill + byte(i)
	}
	return mk
}

func TestRefParsingAndExtraction(t *testing.T) {
	if name, ok, err := ParseRef("${secret:mllp_cert}"); err != nil || !ok || name != "mllp_cert" {
		t.Fatalf("ParseRef valid = (%q, %v, %v)", name, ok, err)
	}
	if name, ok, err := ParseRef("literal-value"); err != nil || ok || name != "" {
		t.Fatalf("ParseRef literal = (%q, %v, %v)", name, ok, err)
	}
	for _, bad := range []string{
		"${secret:}",
		"${secret:unterminated",
		"${secret:bad name}",
		"${secret:${nested}}",
		"prefix-${secret:a}",
	} {
		if _, _, err := ParseRef(bad); err == nil {
			t.Errorf("ParseRef(%q) succeeded, expected error", bad)
		}
	}

	refs, err := ExtractRefs("user=${secret:smb_user} pass=${secret:smb_pw} dup=${secret:smb_user}")
	if err != nil {
		t.Fatalf("ExtractRefs: %v", err)
	}
	if len(refs) != 2 || refs[0] != "smb_user" || refs[1] != "smb_pw" {
		t.Fatalf("ExtractRefs = %v", refs)
	}
	if _, err := ExtractRefs("${secret:unterminated"); err == nil {
		t.Fatal("expected error for unterminated ExtractRefs")
	}
	if _, err := ExtractRefs("${secret:bad space}"); err == nil {
		t.Fatal("expected error for invalid name in ExtractRefs")
	}
}

func TestEnvelopeRoundTripTamperAndRewrap(t *testing.T) {
	k1 := testKey(1, 0x10)
	k2 := testKey(2, 0x50)
	ring, err := NewKeyRing(k1)
	if err != nil {
		t.Fatal(err)
	}
	defer ring.Zero()

	src := rnd.NewSeeded(7)
	plain := []byte("super-secret-db-password")
	env, err := Encrypt("db_pw", plain, k1, src)
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}

	got, err := Decrypt("db_pw", env, ring)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !Equal(got, plain) {
		t.Fatalf("Decrypt = %q, want %q", got, plain)
	}

	// Wrong secret name (AAD mismatch)
	if _, err := Decrypt("other_pw", env, ring); err == nil {
		t.Fatal("expected error for wrong secret name AAD")
	}

	// Tampered ciphertext
	badCT := env
	badCT.Ciphertext = append([]byte(nil), env.Ciphertext...)
	badCT.Ciphertext[len(badCT.Ciphertext)-1] ^= 0xFF
	if _, err := Decrypt("db_pw", badCT, ring); err == nil {
		t.Fatal("expected tamper error on ciphertext")
	}

	// Tampered wrapped DEK
	badDEK := env
	badDEK.WrappedDEK = append([]byte(nil), env.WrappedDEK...)
	badDEK.WrappedDEK[len(badDEK.WrappedDEK)-1] ^= 0xFF
	if _, err := Decrypt("db_pw", badDEK, ring); err == nil {
		t.Fatal("expected tamper error on wrapped DEK")
	}

	// Wrong key ID
	wrongID := env
	wrongID.KeyID = 99
	if _, err := Decrypt("db_pw", wrongID, ring); err == nil {
		t.Fatal("expected unknown key id error")
	}

	// Unsupported envelope version
	badVer := env
	badVer.Ciphertext = append([]byte(nil), env.Ciphertext...)
	badVer.Ciphertext[0] = 0x02
	if _, err := Decrypt("db_pw", badVer, ring); err == nil {
		t.Fatal("expected unsupported version error")
	}

	// Rewrap to k2
	rewrapped, err := Rewrap("db_pw", env, ring, k2, src)
	if err != nil {
		t.Fatalf("Rewrap: %v", err)
	}
	ring2, err := NewKeyRing(k2)
	if err != nil {
		t.Fatal(err)
	}
	got2, err := Decrypt("db_pw", rewrapped, ring2)
	if err != nil {
		t.Fatalf("Decrypt after Rewrap: %v", err)
	}
	if !Equal(got2, plain) {
		t.Fatalf("Decrypt after Rewrap = %q, want %q", got2, plain)
	}
}

func TestProviders(t *testing.T) {
	ctx := context.Background()
	rawKey := testKey(1, 0x33).Key
	dir := t.TempDir()

	// Raw 32-byte file
	rawPath := filepath.Join(dir, "raw.key")
	if err := os.WriteFile(rawPath, rawKey[:], 0o600); err != nil {
		t.Fatal(err)
	}
	ring, err := (FileProvider{Path: rawPath}).Load(ctx)
	if err != nil {
		t.Fatalf("FileProvider raw: %v", err)
	}
	if ring.Active().Key != rawKey {
		t.Fatal("raw key mismatch")
	}

	// Hex file with trailing newline
	hexPath := filepath.Join(dir, "hex.key")
	if err := os.WriteFile(hexPath, []byte(hex.EncodeToString(rawKey[:])+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ringHex, err := (FileProvider{Path: hexPath}).Load(ctx)
	if err != nil || ringHex.Active().Key != rawKey {
		t.Fatalf("FileProvider hex: %v", err)
	}

	// JSON keyring via EnvProvider
	k2 := testKey(2, 0x77)
	jsonRing := fmt.Sprintf(`{"active":2,"keys":{"1":%q,"2":%q}}`,
		base64.StdEncoding.EncodeToString(rawKey[:]),
		base64.StdEncoding.EncodeToString(k2.Key[:]))
	ep := EnvProvider{
		VarName: "JC_KEY",
		Lookup:  func(k string) (string, bool) { return jsonRing, k == "JC_KEY" },
	}
	ringEnv, err := ep.Load(ctx)
	if err != nil {
		t.Fatalf("EnvProvider JSON keyring: %v", err)
	}
	if ringEnv.Active().ID != 2 {
		t.Fatalf("active id = %d, want 2", ringEnv.Active().ID)
	}
	if _, ok := ringEnv.Get(1); !ok {
		t.Fatal("expected old key 1 in ring")
	}

	// Unix permission check helper
	if err := validateFilePerm("linux", 0o644); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected forbidden for 0644 on linux, got %v", err)
	}
	if err := validateFilePerm("linux", 0o600); err != nil {
		t.Fatalf("0600 on linux failed: %v", err)
	}
	if err := validateFilePerm("windows", 0o644); err != nil {
		t.Fatalf("windows perm check should not fail on POSIX mode bits: %v", err)
	}

	// Error cases
	if _, err := (FileProvider{Path: ""}).Load(ctx); err == nil {
		t.Fatal("expected error for empty path")
	}
	if _, err := (FileProvider{Path: dir}).Load(ctx); err == nil {
		t.Fatal("expected error for directory path")
	}
	if _, err := (EnvProvider{VarName: "MISSING", Lookup: func(string) (string, bool) { return "", false }}).Load(ctx); err == nil {
		t.Fatal("expected error for missing env var")
	}
	if _, err := parseKeyMaterial([]byte("too-short")); err == nil {
		t.Fatal("expected error for invalid key format")
	}
}

func TestSecretStoreCRUDRekeyAndCanary(t *testing.T) {
	ctx := context.Background()
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(t.TempDir(), "secrets.db"),
		Durability: sqlite.DurabilityFull,
		ReaderPool: 4,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	k1 := testKey(1, 0x11)
	k2 := testKey(2, 0x22)
	ring, err := NewKeyRing(k1)
	if err != nil {
		t.Fatal(err)
	}
	fc := clock.NewFake(time.Unix(1700000000, 0))
	st, err := NewStore(db, ring, fc, rnd.NewSeeded(1))
	if err != nil {
		t.Fatal(err)
	}

	const canary = "SECRET_CANARY_VALUE_XYZ_9911"
	if err := st.Put(ctx, "sftp_key", []byte(canary), "SFTP private key", "admin"); err != nil {
		t.Fatalf("Put: %v", err)
	}

	// Metadata list must never contain secret plaintext.
	meta, err := st.List(ctx)
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(meta) != 1 || meta[0].Name != "sftp_key" || meta[0].KeyID != 1 {
		t.Fatalf("unexpected metadata: %+v", meta)
	}

	// Resolve ${secret:name} and literal
	got, err := st.Resolve(ctx, "${secret:sftp_key}")
	if err != nil || string(got) != canary {
		t.Fatalf("Resolve(ref) = (%q, %v)", got, err)
	}
	lit, err := st.Resolve(ctx, "plain-string")
	if err != nil || string(lit) != "plain-string" {
		t.Fatalf("Resolve(literal) = (%q, %v)", lit, err)
	}

	// Rekey to k2 and verify old key is no longer required after reopening with {k2} only.
	fc.Advance(time.Minute)
	n, err := st.Rekey(ctx, k2, "admin")
	if err != nil || n != 1 {
		t.Fatalf("Rekey = (%d, %v), want (1, nil)", n, err)
	}

	ringOnlyK2, err := NewKeyRing(k2)
	if err != nil {
		t.Fatal(err)
	}
	st2, err := NewStore(db, ringOnlyK2, fc, nil)
	if err != nil {
		t.Fatal(err)
	}
	gotAfterRekey, err := st2.Get(ctx, "sftp_key")
	if err != nil || string(gotAfterRekey) != canary {
		t.Fatalf("Get after rekey = (%q, %v)", gotAfterRekey, err)
	}

	// Update existing secret and delete
	if err := st2.Put(ctx, "sftp_key", []byte("updated"), "updated desc", "admin"); err != nil {
		t.Fatalf("Put update: %v", err)
	}
	if err := st2.Delete(ctx, "sftp_key"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := st2.Get(ctx, "sftp_key"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected NotFound after Delete, got %v", err)
	}
	if err := st2.Delete(ctx, "sftp_key"); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected NotFound on second Delete, got %v", err)
	}

	// Canary: slog redaction + error messages must never leak canary
	var logBuf bytes.Buffer
	logger, _ := logging.New(logging.Options{Level: "debug", Format: "json", Output: &logBuf})
	logger.Info("secret op", slog.String("secret", canary), slog.String("name", "sftp_key"))
	if strings.Contains(logBuf.String(), canary) {
		t.Fatalf("canary leaked in logs: %s", logBuf.String())
	}

	// Edge cases and validation coverage
	if _, err := NewKeyRing(MasterKey{ID: 0}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatal("expected error for active key id 0")
	}
	if _, err := NewKeyRing(k1, MasterKey{ID: 0}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatal("expected error for prev key id 0")
	}
	if _, err := NewKeyRing(k1, k2, k2); !errs.HasKind(err, errs.KindConflict) {
		t.Fatal("expected duplicate key id error")
	}
	if err := ring.SetActive(MasterKey{ID: 0}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatal("expected SetActive(0) error")
	}
	if _, err := Encrypt("bad name", []byte("x"), k1, nil); err == nil {
		t.Fatal("expected Encrypt invalid name error")
	}
	if _, err := Encrypt("ok", []byte("x"), MasterKey{ID: 0}, nil); err == nil {
		t.Fatal("expected Encrypt missing master key error")
	}
	if _, err := Decrypt("ok", Envelope{KeyID: 1}, nil); err == nil {
		t.Fatal("expected Decrypt nil ring error")
	}
	if _, err := Decrypt("ok", Envelope{KeyID: 1, WrappedDEK: []byte("short"), Ciphertext: []byte("short")}, ring); err == nil {
		t.Fatal("expected Decrypt short payload error")
	}
	if _, err := Rewrap("ok", Envelope{KeyID: 1}, nil, k2, nil); err == nil {
		t.Fatal("expected Rewrap nil ring error")
	}
	if _, err := Rewrap("ok", Envelope{KeyID: 1}, ring, MasterKey{ID: 0}, nil); err == nil {
		t.Fatal("expected Rewrap target key id 0 error")
	}
	if _, err := NewStore(nil, ring, nil, nil); err == nil {
		t.Fatal("expected NewStore nil db error")
	}
	if _, err := NewStore(db, nil, nil, nil); err == nil {
		t.Fatal("expected NewStore nil ring error")
	}
	if _, err := st2.Rekey(ctx, MasterKey{ID: 0}, "admin"); err == nil {
		t.Fatal("expected Rekey id 0 error")
	}
	for _, badKey := range []string{
		"",
		"{bad-json",
		`{"active":0,"keys":{}}`,
		`{"active":1,"keys":{"abc":"x"}}`,
		`{"active":2,"keys":{"1":"` + base64.StdEncoding.EncodeToString(k1.Key[:]) + `"}}`,
		`{"active":1,"keys":{"1":"bad"}}`,
	} {
		if _, err := parseKeyMaterial([]byte(badKey)); err == nil {
			t.Errorf("expected parseKeyMaterial error for %q", badKey)
		}
	}

	// Failing rnd.Source and closed-DB error coverage
	failSrc := failingRandSource{}
	if _, err := Encrypt("ok", []byte("x"), k1, failSrc); err == nil {
		t.Fatal("expected Encrypt error on failing entropy")
	}
	sampleEnv, err := Encrypt("ok", []byte("x"), k1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Rewrap("ok", sampleEnv, ring, k2, failSrc); err == nil {
		t.Fatal("expected Rewrap error on failing entropy")
	}
	if _, err := (FileProvider{Path: filepath.Join(t.TempDir(), "nonexistent.key")}).Load(ctx); err == nil {
		t.Fatal("expected missing key file error")
	}
	if _, err := (EnvProvider{VarName: ""}).Load(ctx); err == nil {
		t.Fatal("expected empty env var error")
	}
	if _, err := st2.Resolve(ctx, "${secret:bad name}"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected invalid ref error, got %v", err)
	}
	_ = db.Close()
	if err := st2.Put(ctx, "k", []byte("v"), "", "u"); err == nil {
		t.Fatal("expected Put error on closed DB")
	}
	if _, err := st2.Get(ctx, "k"); err == nil {
		t.Fatal("expected Get error on closed DB")
	}
	if err := st2.Delete(ctx, "k"); err == nil {
		t.Fatal("expected Delete error on closed DB")
	}
	if _, err := st2.List(ctx); err == nil {
		t.Fatal("expected List error on closed DB")
	}
	if _, err := st2.Rekey(ctx, k2, "u"); err == nil {
		t.Fatal("expected Rekey error on closed DB")
	}
}

type failingRandSource struct{}

func (failingRandSource) Read([]byte) (int, error)  { return 0, fmt.Errorf("no entropy") }
func (failingRandSource) Bytes(int) ([]byte, error) { return nil, fmt.Errorf("no entropy") }
func (failingRandSource) Uint64() (uint64, error)   { return 0, fmt.Errorf("no entropy") }
func (failingRandSource) Float64() (float64, error) { return 0, fmt.Errorf("no entropy") }

func FuzzParseRef(f *testing.F) {
	for _, s := range []string{"", "plain", "${secret:a}", "${secret:}", "${secret:${x}}", "x${secret:a}"} {
		f.Add(s)
	}
	f.Fuzz(func(_ *testing.T, s string) {
		_, _, _ = ParseRef(s)
		_, _ = ExtractRefs(s)
	})
}
