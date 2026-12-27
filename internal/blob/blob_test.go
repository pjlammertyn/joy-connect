// SPDX-License-Identifier: MPL-2.0

package blob

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jonboulle/clockwork"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/rnd"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

type fakeClock struct{ fc *clockwork.FakeClock }

func newFakeClock() *fakeClock                                        { return &fakeClock{fc: clockwork.NewFakeClock()} }
func (c *fakeClock) Now() time.Time                                   { return c.fc.Now().UTC() }
func (c *fakeClock) Since(t time.Time) time.Duration                  { return c.fc.Since(t) }
func (c *fakeClock) Until(t time.Time) time.Duration                  { return c.fc.Until(t) }
func (c *fakeClock) After(d time.Duration) <-chan time.Time           { return c.fc.After(d) }
func (c *fakeClock) NewTimer(d time.Duration) clock.Timer             { return nil }
func (c *fakeClock) NewTicker(d time.Duration) clock.Ticker           { return nil }
func (c *fakeClock) Sleep(ctx context.Context, d time.Duration) error { return nil }
func (c *fakeClock) Advance(d time.Duration)                          { c.fc.Advance(d) }

func openTestSQLite(t *testing.T, clk clock.Clock) *sqlite.Store {
	t.Helper()
	st, err := sqlite.Open(context.Background(), sqlite.Options{
		Path:       filepath.Join(t.TempDir(), "test.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clk,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st
}

func makeMasterKey(id uint32, fill byte) secrets.MasterKey {
	var mk secrets.MasterKey
	mk.ID = id
	for i := range mk.Key {
		mk.Key[i] = fill + byte(i)
	}
	return mk
}

func TestRefParseAndFormat(t *testing.T) {
	sum := sha256.Sum256([]byte("hello world"))
	ref := Ref{SHA256: sum, Size: 11, Type: "text/plain"}
	s := ref.String()
	parsed, err := ParseRef(s)
	if err != nil {
		t.Fatalf("ParseRef(%q): %v", s, err)
	}
	if !parsed.Equal(ref) || parsed.Size != 11 || parsed.Type != "text/plain" {
		t.Fatalf("parsed mismatch: %+v vs %+v", parsed, ref)
	}
	if _, err := ParseRef("http://example.com"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error for bad scheme, got %v", err)
	}
	if _, err := ParseRef(refSchemePrefix + "abcd"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error for short hash, got %v", err)
	}
	if _, err := ParseRef(refSchemePrefix + strings.Repeat("z", 64)); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error for non-hex hash, got %v", err)
	}
	if _, err := ParseRef(refSchemePrefix + ref.Hex() + "?size=-5"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error for negative size, got %v", err)
	}
}

func TestStorePlainPutOpenDedupeGCVerify(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	db := openTestSQLite(t, clk)

	if _, err := NewStore(StoreOptions{DB: db}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected empty_root error, got %v", err)
	}
	if _, err := NewStore(StoreOptions{RootDir: t.TempDir()}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected nil_db error, got %v", err)
	}
	if _, err := NewStore(StoreOptions{RootDir: t.TempDir(), DB: db, EncryptContent: true}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected missing_keyring error, got %v", err)
	}

	st, err := NewStore(StoreOptions{
		RootDir:        t.TempDir(),
		DB:             db,
		DefaultMaxSize: 1024,
		DefaultTTL:     10 * time.Minute,
		Clock:          clk,
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, _, err := st.Put(ctx, nil, PutOptions{}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected nil reader error, got %v", err)
	}
	if _, _, err := st.Put(ctx, bytes.NewReader(make([]byte, 2000)), PutOptions{}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected too_large error, got %v", err)
	}

	payload := []byte("fhir binary attachment payload 12345")
	ref1, lease1, err := st.Put(ctx, bytes.NewReader(payload), PutOptions{Type: "application/pdf", Owner: "upload"})
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	ref2, lease2, err := st.Put(ctx, bytes.NewReader(payload), PutOptions{Type: "application/pdf"})
	if err != nil {
		t.Fatalf("Put dedupe: %v", err)
	}
	if !ref1.Equal(ref2) {
		t.Fatalf("expected equal digest on dedupe")
	}
	m := st.Metrics()
	if m.DedupeHits != 1 || m.PutBytes != int64(2*len(payload)) {
		t.Fatalf("unexpected metrics: %+v", m)
	}

	rc, err := st.Open(ctx, ref1)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, payload) {
		t.Fatalf("content mismatch")
	}

	// Link ref1 permanently to a message and release leases.
	if err := st.LinkOwner(ctx, "message", "flowA/1/0", []Ref{ref1}); err != nil {
		t.Fatalf("LinkOwner: %v", err)
	}
	if err := lease1.Release(ctx); err != nil {
		t.Fatalf("lease1 Release: %v", err)
	}
	if err := lease2.Release(ctx); err != nil {
		t.Fatalf("lease2 Release: %v", err)
	}
	info, err := st.Stat(ctx, ref1)
	if err != nil || info.RefCount != 1 || info.Encrypted {
		t.Fatalf("Stat unexpected: (%+v, %v)", info, err)
	}

	// Put another blob without permanent link, let its lease expire, and verify GC collects only unlinked one.
	ephem := []byte("ephemeral unlinked data")
	refEph, _, err := st.Put(ctx, bytes.NewReader(ephem), PutOptions{TTL: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	clk.Advance(2 * time.Minute)
	deleted, err := st.GC(ctx, 30*time.Second)
	if err != nil || deleted != 1 {
		t.Fatalf("GC = (%d, %v), want 1", deleted, err)
	}
	if _, err := st.Open(ctx, refEph); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected NotFound after GC, got %v", err)
	}

	// Verify reports healthy on ref1; removing file causes Verify to flag Missing.
	rep, err := st.Verify(ctx)
	if err != nil || rep.Checked != 1 || len(rep.Missing) != 0 || len(rep.Corrupt) != 0 {
		t.Fatalf("Verify healthy = (%+v, %v)", rep, err)
	}
	pRef1, err := st.blobPath(ref1.Hex())
	if err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(pRef1)
	rep2, err := st.Verify(ctx)
	if err != nil || len(rep2.Missing) != 1 {
		t.Fatalf("Verify missing = (%+v, %v)", rep2, err)
	}
}

func TestStoreEncryptedChunkSeekAndRotation(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock()
	db := openTestSQLite(t, clk)

	k1 := makeMasterKey(1, 0x10)
	k2 := makeMasterKey(2, 0x70)
	ring, err := secrets.NewKeyRing(k1)
	if err != nil {
		t.Fatal(err)
	}

	st, err := NewStore(StoreOptions{
		RootDir:        t.TempDir(),
		DB:             db,
		Ring:           ring,
		EncryptContent: true,
		Clock:          clk,
		Random:         rnd.Crypto(),
	})
	if err != nil {
		t.Fatal(err)
	}

	// 150 KiB payload crosses multiple 64 KiB encryption chunks.
	big := make([]byte, 150*1024+13)
	if _, err := io.ReadFull(rand.Reader, big); err != nil {
		t.Fatal(err)
	}

	ref, lease, err := st.Put(ctx, bytes.NewReader(big), PutOptions{Type: "application/dicom"})
	if err != nil {
		t.Fatalf("Put encrypted: %v", err)
	}
	defer func() { _ = lease.Release(ctx) }()

	// Rotate active key in KeyRing (k1 remains in ring for decrypting old blobs).
	if err := ring.SetActive(k2); err != nil {
		t.Fatal(err)
	}

	rc, err := st.Open(ctx, ref)
	if err != nil {
		t.Fatalf("Open encrypted: %v", err)
	}
	defer func() { _ = rc.Close() }()

	// Full read
	gotAll, err := io.ReadAll(rc)
	if err != nil || !bytes.Equal(gotAll, big) {
		t.Fatalf("encrypted full read mismatch: len=%d err=%v", len(gotAll), err)
	}

	// Seek across chunk boundaries (chunk 1 starts at 65536).
	pos, err := rc.Seek(65530, io.SeekStart)
	if err != nil || pos != 65530 {
		t.Fatalf("SeekStart = (%d, %v)", pos, err)
	}
	slice := make([]byte, 32)
	if _, err := io.ReadFull(rc, slice); err != nil || !bytes.Equal(slice, big[65530:65562]) {
		t.Fatalf("cross-chunk seek read mismatch: %v", err)
	}

	endPos, err := rc.Seek(-13, io.SeekEnd)
	if err != nil || endPos != int64(len(big)-13) {
		t.Fatalf("SeekEnd = (%d, %v)", endPos, err)
	}
	tail, err := io.ReadAll(rc)
	if err != nil || !bytes.Equal(tail, big[len(big)-13:]) {
		t.Fatalf("tail read mismatch: %v", err)
	}

	info, err := st.Stat(ctx, ref)
	if err != nil || !info.Encrypted || info.KeyID != 1 {
		t.Fatalf("Stat encrypted = (%+v, %v)", info, err)
	}

	// Tx Link + Unlink + Verify
	err = db.Submit(ctx, sqlite.Unit{
		Flow: "test",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			if err := st.Link(tx, "message", "f1/10/0", []Ref{ref}); err != nil {
				return err
			}
			return st.UnlinkTx(ctx, tx, "message", "f1/10/0")
		},
	})
	if err != nil {
		t.Fatalf("tx Link/UnlinkTx: %v", err)
	}

	// Verify catches corrupt blob bytes on disk.
	p, err := st.blobPath(ref.Hex())
	if err != nil {
		t.Fatal(err)
	}
	rawDisk, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	rawDisk[len(rawDisk)-1] ^= 0xFF
	if err := os.WriteFile(p, rawDisk, 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := st.Verify(ctx)
	if err != nil || len(rep.Corrupt) != 1 {
		t.Fatalf("expected 1 corrupt blob in Verify, got (%+v, %v)", rep, err)
	}

	// Removing key 1 from ring should prevent decrypting old blob.
	ringOnly2, _ := secrets.NewKeyRing(k2)
	st2, _ := NewStore(StoreOptions{RootDir: st.root, DB: db, Ring: ringOnly2, EncryptContent: true})
	if _, err := st2.Open(ctx, ref); !errs.HasKind(err, errs.KindInternal) {
		t.Fatalf("expected unknown_key_id error, got %v", err)
	}

	// Extra edge-case coverage: Stat missing, SeekCurrent/invalid whence/negative seek, encrypted empty & oversize, nil checks.
	if _, err := st2.Stat(ctx, Ref{}); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected NotFound on unknown Stat, got %v", err)
	}
	refEmpty, leaseEmpty, err := st.Put(ctx, bytes.NewReader(nil), PutOptions{})
	if err != nil {
		t.Fatalf("Put empty encrypted: %v", err)
	}
	_ = leaseEmpty.Release(ctx)
	rcEmpty, err := st.Open(ctx, refEmpty)
	if err != nil {
		t.Fatalf("Open empty encrypted: %v", err)
	}
	if _, err := rcEmpty.Seek(-1, io.SeekStart); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected negative seek validation error, got %v", err)
	}
	if _, err := rcEmpty.Seek(0, 99); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected invalid whence validation error, got %v", err)
	}
	if pos, err := rcEmpty.Seek(0, io.SeekCurrent); err != nil || pos != 0 {
		t.Fatalf("SeekCurrent = (%d, %v)", pos, err)
	}
	bEmpty, _ := io.ReadAll(rcEmpty)
	_ = rcEmpty.Close()
	if len(bEmpty) != 0 {
		t.Fatalf("expected 0 bytes, got %d", len(bEmpty))
	}
	if _, _, err := st.Put(ctx, bytes.NewReader(make([]byte, 200)), PutOptions{MaxSize: 50}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected too_large on encrypted put, got %v", err)
	}
	if err := st.Link(nil, "message", "a", nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected nil tx validation error")
	}
	if err := st.UnlinkTx(ctx, nil, "message", "a"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected nil tx validation error")
	}
	// Context cancelled Open & Verify missing encrypted + nil lease release
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := st.Open(cctx, ref); err == nil {
		t.Fatal("expected cancelled Open error")
	}
	// Plaintext SeekStart/SeekEnd + Open on non-encrypted blob
	plainRef, pLease, _ := st.Put(ctx, bytes.NewReader([]byte("0123456789")), PutOptions{Owner: "seek"})
	_ = pLease.Release(ctx)
	prc, err := st.Open(ctx, plainRef)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = prc.Seek(4, io.SeekStart)
	buf4 := make([]byte, 3)
	_, _ = io.ReadFull(prc, buf4)
	_ = prc.Close()
	if string(buf4) != "456" {
		t.Fatalf("plain seek = %q, want 456", string(buf4))
	}
	if _, err := NewStore(StoreOptions{RootDir: t.TempDir(), DB: db}); err != nil {
		t.Fatal(err)
	}
	var nilLease *Lease
	if err := nilLease.Release(ctx); err != nil {
		t.Fatalf("nil lease Release should be no-op, got %v", err)
	}
	if _, err := ParseRef(refSchemePrefix + ref.Hex() + "?size=abc"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatal("expected non-numeric size query error")
	}
	if _, err := ParseRef(refSchemePrefix + ref.Hex() + "?%ZZ"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatal("expected bad URL query error")
	}
	// Extra coverage: LinkOwner empty, GC with negative grace, Verify with unreadable/corrupt open & Stat
	if err := st.LinkOwner(ctx, "message", "empty", nil); err != nil {
		t.Fatalf("empty LinkOwner should no-op, got %v", err)
	}
	if _, err := st.GC(ctx, -time.Second); err != nil {
		t.Fatalf("GC negative grace: %v", err)
	}
	// Missing ref Open -> NotFound + Metrics increment
	beforeMiss := st.Metrics().MissingHits
	var missingRef Ref
	missingRef.SHA256[0] = 0x99
	if _, err := st.Open(ctx, missingRef); !errs.HasKind(err, errs.KindNotFound) {
		t.Fatalf("expected NotFound, got %v", err)
	}
	if st.Metrics().MissingHits != beforeMiss+1 {
		t.Fatalf("expected MissingHits increment")
	}
	// Cancel ctx mid-Put & bad Verify / Open bad digest
	putCtx, cancelPut := context.WithCancel(ctx)
	cancelPut()
	if _, _, err := st.Put(putCtx, bytes.NewReader([]byte("x")), PutOptions{}); err == nil {
		t.Fatal("expected cancelled Put error")
	}
	if err := db.Submit(ctx, sqlite.Unit{
		Flow: "seed",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO blobs(sha256, size_bytes, media_type, enc_key_id, created_at_ns) VALUES ('nothex', 1, 'application/octet-stream', 0, 1)`)
			return err
		},
	}); err == nil {
		if repCorrupt, verr := st.Verify(ctx); verr != nil || len(repCorrupt.Corrupt) == 0 {
			t.Fatalf("expected Verify to flag bad sha256 row, got (%+v, %v)", repCorrupt, verr)
		}
	}
	if parseLeaseExpiry("malformed") != 0 || parseLeaseExpiry("a:notanint") != 0 {
		t.Fatal("expected parseLeaseExpiry = 0 on malformed inputs")
	}
	// Cover GC(0) with unreferenced old blob & Unlink
	ephem2, _, err := st.Put(ctx, bytes.NewReader([]byte("unlink-me")), PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.LinkOwner(ctx, "tmpowner", "id1", []Ref{ephem2}); err != nil {
		t.Fatal(err)
	}
	if err := st.Unlink(ctx, "tmpowner", "id1"); err != nil {
		t.Fatal(err)
	}
	if err := st.LinkOwner(ctx, "", "id1", []Ref{ephem2}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatal("expected empty ownerKind validation error")
	}
	if err := st.db.Submit(ctx, sqlite.Unit{
		Flow: "seed",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO blob_refs(sha256, owner_kind, owner_id, created_at_ns) VALUES (?, 'pending', 'badformat', 1)`, ref.Hex())
			return err
		},
	}); err == nil {
		if _, err := st.GC(ctx, 0); err != nil {
			t.Fatalf("GC expired bad lease: %v", err)
		}
	}
}
