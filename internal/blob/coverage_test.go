// SPDX-License-Identifier: MPL-2.0

package blob

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/rnd"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

type errReader struct {
	err error
}

func (e errReader) Read([]byte) (int, error) {
	return 0, e.err
}

func TestOpenEncryptedErrorPaths(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	db := openTestSQLite(t, clk)
	k1 := makeMasterKey(1, 0x20)
	ring, err := secrets.NewKeyRing(k1)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	st, err := NewStore(StoreOptions{
		RootDir:        root,
		DB:             db,
		Ring:           ring,
		EncryptContent: true,
		Clock:          clk,
		Random:         rnd.Crypto(),
	})
	if err != nil {
		t.Fatal(err)
	}

	payload := []byte("secret attachment body for error path testing")
	ref, lease, err := st.Put(ctx, bytes.NewReader(payload), PutOptions{Type: "text/plain"})
	if err != nil {
		t.Fatal(err)
	}
	_ = lease.Release(ctx)

	blobFile, err := st.blobPath(ref.Hex())
	if err != nil {
		t.Fatal(err)
	}
	origBytes, err := os.ReadFile(blobFile)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("missing keyring", func(t *testing.T) {
		noRingStore := &Store{root: root, db: db, ring: nil}
		f, err := os.Open(blobFile)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := noRingStore.openEncrypted(f, ref); err == nil || !strings.Contains(err.Error(), "missing_keyring") {
			t.Fatalf("expected missing_keyring error, got %v", err)
		}
	})

	t.Run("truncated header", func(t *testing.T) {
		tmp := filepath.Join(t.TempDir(), "trunc")
		if err := os.WriteFile(tmp, []byte(encMagic+"short"), 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(tmp)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.openEncrypted(f, ref); err == nil || !strings.Contains(err.Error(), "corrupt_header") {
			t.Fatalf("expected corrupt_header error, got %v", err)
		}
	})

	t.Run("invalid header lengths", func(t *testing.T) {
		bad := append([]byte(nil), origBytes...)
		binary.BigEndian.PutUint16(bad[24:26], 0) // wrappedDEKLen = 0
		tmp := filepath.Join(t.TempDir(), "badlen")
		if err := os.WriteFile(tmp, bad, 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(tmp)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.openEncrypted(f, ref); err == nil || !strings.Contains(err.Error(), "corrupt_header") {
			t.Fatalf("expected corrupt_header error for bad lengths, got %v", err)
		}
	})

	t.Run("corrupt wrapped DEK", func(t *testing.T) {
		bad := append([]byte(nil), origBytes...)
		bad[30] ^= 0xFF
		tmp := filepath.Join(t.TempDir(), "baddek")
		if err := os.WriteFile(tmp, bad, 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(tmp)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.openEncrypted(f, ref); err == nil || !strings.Contains(err.Error(), "unwrap_failed") {
			t.Fatalf("expected unwrap_failed error, got %v", err)
		}
	})

	t.Run("corrupt sealed metadata", func(t *testing.T) {
		bad := append([]byte(nil), origBytes...)
		bad[105] ^= 0xFF
		tmp := filepath.Join(t.TempDir(), "badmeta")
		if err := os.WriteFile(tmp, bad, 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(tmp)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.openEncrypted(f, ref); err == nil || !strings.Contains(err.Error(), "corrupt_meta") {
			t.Fatalf("expected corrupt_meta error, got %v", err)
		}
	})

	t.Run("digest mismatch", func(t *testing.T) {
		wrongRef := ref
		wrongRef.SHA256[0] ^= 0xFF
		f, err := os.Open(blobFile)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.openEncrypted(f, wrongRef); err == nil || !strings.Contains(err.Error(), "digest_mismatch") {
			t.Fatalf("expected digest_mismatch error, got %v", err)
		}
	})

	t.Run("openAESGCM too short", func(t *testing.T) {
		if _, err := openAESGCM(k1.Key[:], []byte("short"), nil); err == nil {
			t.Fatal("expected ciphertext too short error")
		}
	})

	t.Run("loadChunk negative index and Read zero len", func(t *testing.T) {
		rc, err := st.Open(ctx, ref)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = rc.Close() }()

		n, err := rc.Read(nil)
		if n != 0 || err != nil {
			t.Fatalf("Read(nil) = (%d, %v), want (0, nil)", n, err)
		}
		ers := rc.(*encryptedReadSeeker)
		if err := ers.loadChunk(-1); err == nil {
			t.Fatal("expected error for negative chunk index")
		}
		// Corrupt chunk read past end of truncated file
		tmp := filepath.Join(t.TempDir(), "trunc_chunk")
		if err := os.WriteFile(tmp, origBytes[:encHeaderSize+4], 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(tmp)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		ers2 := &encryptedReadSeeker{f: f, gcm: ers.gcm, fileNonce: ers.fileNonce, size: int64(len(payload))}
		if err := ers2.loadChunk(0); err == nil {
			t.Fatal("expected ReadFull error on truncated chunk")
		}
	})
}

func TestStoreEdgeCasesAndGC(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	db := openTestSQLite(t, clk)
	k1 := makeMasterKey(1, 0x30)
	ring, err := secrets.NewKeyRing(k1)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	st, err := NewStore(StoreOptions{
		RootDir: root,
		DB:      db,
		Clock:   clk,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Put read error on plain stream
	boom := errors.New("read boom")
	if _, _, err := st.Put(ctx, errReader{err: boom}, PutOptions{}); err == nil || !errors.Is(err, boom) {
		t.Fatalf("expected read error, got %v", err)
	}

	// Open with invalid sha256 (empty Ref hex is 64 zeros so valid; test blobPath directly)
	if _, err := st.blobPath("BAD"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error for short sha256")
	}

	// Catalog expects plaintext (enc_key_id=0) but file has encMagic
	sum := sha256.Sum256([]byte("fake-enc"))
	fakeRef := Ref{SHA256: sum, Size: int64(len(encMagic) + 10)}
	p, err := st.blobPath(fakeRef.Hex())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(encMagic+"0123456789"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := db.Submit(ctx, sqlite.Unit{
		Flow: "seed",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO blobs(sha256, size_bytes, media_type, enc_key_id, created_at_ns) VALUES (?, 18, 'application/octet-stream', 0, 1)`, fakeRef.Hex())
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Open(ctx, fakeRef); err == nil || !strings.Contains(err.Error(), "encryption_mismatch") {
		t.Fatalf("expected encryption_mismatch error, got %v", err)
	}

	// Uncataloged plaintext file opened by encrypted store -> encryption_downgrade
	plainSum := sha256.Sum256([]byte("plain-uncataloged"))
	plainRef := Ref{SHA256: plainSum, Size: 17}
	plainPath, _ := st.blobPath(plainRef.Hex())
	_ = os.MkdirAll(filepath.Dir(plainPath), 0o700)
	_ = os.WriteFile(plainPath, []byte("plain-uncataloged"), 0o600)
	encStore, err := NewStore(StoreOptions{
		RootDir:        root,
		DB:             db,
		Ring:           ring,
		EncryptContent: true,
		Clock:          clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := encStore.Open(ctx, plainRef); err == nil || !strings.Contains(err.Error(), "encryption_downgrade") {
		t.Fatalf("expected encryption_downgrade error, got %v", err)
	}
	if _, _, err := encStore.Put(ctx, errReader{err: boom}, PutOptions{}); err == nil || !errors.Is(err, boom) {
		t.Fatalf("expected encrypted put read error, got %v", err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err := encStore.Put(cctx, bytes.NewReader([]byte("x")), PutOptions{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled on encrypted put, got %v", err)
	}

	// GC skips corrupt catalog sha256 row and tolerates missing file on disk
	missingSum := sha256.Sum256([]byte("missing-on-disk"))
	missingHex := Ref{SHA256: missingSum}.Hex()
	if err := db.Submit(ctx, sqlite.Unit{
		Flow: "seed",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `INSERT INTO blobs(sha256, size_bytes, media_type, enc_key_id, created_at_ns) VALUES ('nothex', 1, 'application/octet-stream', 0, 1)`); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `INSERT INTO blobs(sha256, size_bytes, media_type, enc_key_id, created_at_ns) VALUES (?, 1, 'application/octet-stream', 0, 1)`, missingHex)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}
	deleted, err := st.GC(ctx, 0)
	if err != nil || deleted < 1 {
		t.Fatalf("GC = (%d, %v), want >= 1", deleted, err)
	}
}
