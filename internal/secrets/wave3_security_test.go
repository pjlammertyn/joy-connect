// SPDX-License-Identifier: MPL-2.0

package secrets

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func TestDeriveSubkeyAndKeyRingHardening(t *testing.T) {
	mk := MasterKey{ID: 1}
	for i := range mk.Key {
		mk.Key[i] = byte(i + 1)
	}

	s1, err := DeriveSubkey(mk, "domain-a")
	if err != nil {
		t.Fatalf("DeriveSubkey(a): %v", err)
	}
	s1Again, err := DeriveSubkey(mk, "domain-a")
	if err != nil {
		t.Fatalf("DeriveSubkey(a) again: %v", err)
	}
	s2, err := DeriveSubkey(mk, "domain-b")
	if err != nil {
		t.Fatalf("DeriveSubkey(b): %v", err)
	}
	if !bytes.Equal(s1[:], s1Again[:]) {
		t.Fatal("DeriveSubkey must be deterministic")
	}
	if bytes.Equal(s1[:], s2[:]) || bytes.Equal(s1[:], mk.Key[:]) {
		t.Fatal("DeriveSubkey must be domain-separated and distinct from master key")
	}
	if _, err := DeriveSubkey(MasterKey{}, "domain-a"); err == nil {
		t.Fatal("expected error for zero key id")
	}
	if _, err := DeriveSubkey(mk, ""); err == nil {
		t.Fatal("expected error for empty domain")
	}

	kr, err := NewKeyRing(mk)
	if err != nil {
		t.Fatal(err)
	}
	conflict := mk
	conflict.Key[0] ^= 0xFF
	if err := kr.SetActive(conflict); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("expected conflict on SetActive with different key bytes, got %v", err)
	}
	if err := kr.AddKey(conflict); !errs.HasKind(err, errs.KindConflict) {
		t.Fatalf("expected conflict on AddKey with different key bytes, got %v", err)
	}

	mk2 := MasterKey{ID: 2}
	mk2.Key[0] = 0xAA
	if err := kr.AddKey(mk2); err != nil {
		t.Fatalf("AddKey(mk2): %v", err)
	}
	if kr.Active().ID != 1 {
		t.Fatalf("AddKey must not change active key, got %d", kr.Active().ID)
	}
	if _, ok := kr.Get(2); !ok {
		t.Fatal("expected key 2 to be readable after AddKey")
	}

	// Verify Zero wipes heap-allocated key material in place.
	ptr := kr.keys[1]
	kr.Zero()
	var zero [keySize]byte
	if !bytes.Equal(ptr.Key[:], zero[:]) {
		t.Fatal("expected KeyRing.Zero to wipe underlying MasterKey bytes")
	}
	if _, ok := kr.Get(1); ok || kr.Active().ID != 0 {
		t.Fatal("expected empty ring after Zero")
	}
}

func TestFileProviderRejectsSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("O_NOFOLLOW test is Unix-specific")
	}
	dir := t.TempDir()
	realFile := filepath.Join(dir, "real.key")
	key := bytes.Repeat([]byte{0x42}, keySize)
	if err := os.WriteFile(realFile, key, 0o600); err != nil {
		t.Fatal(err)
	}
	linkPath := filepath.Join(dir, "link.key")
	if err := os.Symlink(realFile, linkPath); err != nil {
		t.Skipf("symlink unsupported: %v", err)
	}
	if _, err := (FileProvider{Path: linkPath}).Load(context.Background()); err == nil {
		t.Fatal("expected FileProvider.Load to reject symlink via O_NOFOLLOW")
	}
}

func TestStoreRekeyConcurrentReadsAndWrites(t *testing.T) {
	ctx := context.Background()
	db, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(t.TempDir(), "rekey.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	k1 := MasterKey{ID: 1}
	k1.Key[0] = 0x11
	k2 := MasterKey{ID: 2}
	k2.Key[0] = 0x22
	kr, err := NewKeyRing(k1)
	if err != nil {
		t.Fatal(err)
	}
	st, err := NewStore(db, kr, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Put(ctx, "db_pass", []byte("s3cr3t"), "desc", "admin"); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	errCh := make(chan error, 16)
	stop := make(chan struct{})
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					val, gErr := st.Get(ctx, "db_pass")
					if gErr != nil {
						errCh <- gErr
						return
					}
					if string(val) != "s3cr3t" {
						errCh <- errs.New(errs.KindInternal, "bad_val", string(val))
						return
					}
				}
			}
		}()
	}

	if _, err := st.Rekey(ctx, k2, "admin"); err != nil {
		close(stop)
		wg.Wait()
		t.Fatalf("Rekey: %v", err)
	}
	close(stop)
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatalf("concurrent Get failed during Rekey: %v", e)
	}
	if kr.Active().ID != 2 {
		t.Fatalf("expected active key 2 after Rekey, got %d", kr.Active().ID)
	}
}
