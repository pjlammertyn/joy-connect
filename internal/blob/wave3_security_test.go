// SPDX-License-Identifier: MPL-2.0

package blob

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
)

func TestBlobPathValidationAndEncryptionCheck(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	db := openTestSQLite(t, clk)
	ring, err := secrets.NewKeyRing(makeMasterKey(1, 0x33))
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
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
	plainStore, err := NewStore(StoreOptions{
		RootDir: root,
		DB:      db,
		Clock:   clk,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Reject short, non-hex, uppercase, and traversal sha256 strings.
	for _, bad := range []string{"", "abcd", "../../etc/passwd", strings.Repeat("A", 64), strings.Repeat("g", 64)} {
		if _, err := encStore.blobPath(bad); err == nil {
			t.Fatalf("expected blobPath(%q) to fail", bad)
		}
	}

	// Downgrading an encrypted blob on disk to plaintext fails closed on Open.
	encRef, _, err := encStore.Put(ctx, bytes.NewReader([]byte("phi-payload")), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	p, err := encStore.blobPath(encRef.Hex())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("phi-payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := encStore.Open(ctx, encRef); !errs.HasKind(err, errs.KindInternal) {
		t.Fatalf("expected encryption downgrade error, got %v", err)
	}

	// Spoofing a plaintext-catalog blob with JCBENC01 magic fails closed on Open.
	fakeEnc := append([]byte(encMagic), []byte("spoofed-header-bytes")...)
	pRef, _, err := plainStore.Put(ctx, bytes.NewReader(fakeEnc), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := plainStore.Open(ctx, pRef); !errs.HasKind(err, errs.KindInternal) {
		t.Fatalf("expected encryption mismatch error on spoofed magic, got %v", err)
	}
}

func TestBlobConcurrentPutAndGC(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	db := openTestSQLite(t, clk)
	st, err := NewStore(StoreOptions{
		RootDir:    t.TempDir(),
		DB:         db,
		DefaultTTL: 5 * time.Minute,
		Clock:      clk,
	})
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			buf := make([]byte, 256)
			_, _ = rand.Read(buf)
			for j := 0; j < 5; j++ {
				ref, lease, pErr := st.Put(ctx, bytes.NewReader(buf), PutOptions{Owner: fmt.Sprintf("w%d-%d", id, j)})
				if pErr != nil {
					t.Errorf("Put: %v", pErr)
					return
				}
				rc, oErr := st.Open(ctx, ref)
				if oErr != nil {
					t.Errorf("Open after Put: %v", oErr)
					return
				}
				got, _ := io.ReadAll(rc)
				_ = rc.Close()
				if !bytes.Equal(got, buf) {
					t.Errorf("blob mismatch")
					return
				}
				_ = lease.Release(ctx)
			}
		}(i)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 10; i++ {
			_, _ = st.GC(ctx, 10*time.Second)
		}
	}()
	wg.Wait()
}
