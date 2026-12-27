// SPDX-License-Identifier: MPL-2.0

package blob

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/secrets"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func TestHMACAddressingEncryptedBlobs(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(tmp, "blobs.db"),
		Durability: sqlite.DurabilityNormal,
		ReaderPool: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	// Validation: HMACAddressing requires EncryptContent and a KeyRing.
	if _, err := NewStore(StoreOptions{RootDir: tmp, DB: db, HMACAddressing: true}); err == nil {
		t.Fatal("expected error when HMACAddressing enabled without EncryptContent/Ring")
	}

	ring1, err := secrets.NewKeyRing(makeMasterKey(1, 0x11))
	if err != nil {
		t.Fatal(err)
	}
	s1, err := NewStore(StoreOptions{
		RootDir:        filepath.Join(tmp, "s1"),
		DB:             db,
		Ring:           ring1,
		EncryptContent: true,
		HMACAddressing: true,
	})
	if err != nil {
		t.Fatalf("NewStore s1: %v", err)
	}

	payload := []byte("sensitive-clinical-attachment-payload")
	plainSum := sha256.Sum256(payload)
	plainHex := hex.EncodeToString(plainSum[:])

	ref1, lease1, err := s1.Put(ctx, bytes.NewReader(payload), PutOptions{Type: "application/dicom", Owner: "t1"})
	if err != nil {
		t.Fatalf("Put 1: %v", err)
	}
	defer func() { _ = lease1.Release(ctx) }()

	if ref1.Hex() == plainHex {
		t.Fatalf("HMAC-addressed ref must differ from plain SHA-256 (%s)", plainHex)
	}

	// Deduplication with same master key yields identical ref.
	ref2, lease2, err := s1.Put(ctx, bytes.NewReader(payload), PutOptions{Type: "application/dicom", Owner: "t2"})
	if err != nil {
		t.Fatalf("Put 2: %v", err)
	}
	defer func() { _ = lease2.Release(ctx) }()
	if ref1.Hex() != ref2.Hex() {
		t.Fatalf("expected identical HMAC ref for dedupe, got %s vs %s", ref1.Hex(), ref2.Hex())
	}

	// Open & Read round-trips exact plaintext.
	rc, err := s1.Open(ctx, ref1)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("Open/Read = (%q, %v), want %q", got, err, payload)
	}

	// Verify succeeds with matching key.
	rep, err := s1.Verify(ctx)
	if err != nil || rep.Checked != 1 || len(rep.Corrupt) != 0 || len(rep.Missing) != 0 {
		t.Fatalf("Verify s1 = (%+v, %v)", rep, err)
	}

	// Different master key produces a different HMAC ref (mitigates confirmation oracle).
	db2, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(tmp, "blobs2.db"),
		Durability: sqlite.DurabilityNormal,
		ReaderPool: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db2.Close() }()
	ring2, err := secrets.NewKeyRing(makeMasterKey(1, 0x22))
	if err != nil {
		t.Fatal(err)
	}
	s2, err := NewStore(StoreOptions{
		RootDir:        filepath.Join(tmp, "s2"),
		DB:             db2,
		Ring:           ring2,
		EncryptContent: true,
		HMACAddressing: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	refOtherKey, leaseOther, err := s2.Put(ctx, bytes.NewReader(payload), PutOptions{Type: "application/dicom", Owner: "t3"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = leaseOther.Release(ctx) }()
	if refOtherKey.Hex() == ref1.Hex() {
		t.Fatal("different master keys must yield different HMAC blob refs")
	}

	// Verify reports corrupt when ring lacks the blob's enc_key_id.
	ringEmpty, err := secrets.NewKeyRing(makeMasterKey(99, 0x99))
	if err != nil {
		t.Fatal(err)
	}
	sMissingKey, err := NewStore(StoreOptions{
		RootDir:        filepath.Join(tmp, "s1"),
		DB:             db,
		Ring:           ringEmpty,
		EncryptContent: true,
		HMACAddressing: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	repMissingKey, err := sMissingKey.Verify(ctx)
	if err != nil || len(repMissingKey.Corrupt) != 1 {
		t.Fatalf("Verify missing key = (%+v, %v), want 1 corrupt", repMissingKey, err)
	}

	// Verify reports corrupt when ciphertext on disk is tampered.
	bp, err := s1.blobPath(ref1.Hex())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(bp) // #nosec G304 -- test temp path
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0xFF
	if err := os.WriteFile(bp, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	repCorrupt, err := s1.Verify(ctx)
	if err != nil || len(repCorrupt.Corrupt) != 1 {
		t.Fatalf("Verify tampered = (%+v, %v), want 1 corrupt", repCorrupt, err)
	}
}
