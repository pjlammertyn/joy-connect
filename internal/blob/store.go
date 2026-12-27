// SPDX-License-Identifier: MPL-2.0

package blob

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/rnd"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

const (
	defaultMaxBlobSize int64 = 4 << 30 // 4 GiB
	defaultLeaseTTL          = time.Hour
	encMagic                 = "JCBENC01"
	encChunkSize             = 64 * 1024
	encGCMTagSize            = 16
	encNonceSize             = 12
	encWrappedSlot           = 72
	// Header layout (176 bytes):
	// [0:8]   magic "JCBENC01"
	// [8:12]  keyID uint32 BE
	// [12:24] fileNonce (12B)
	// [24:26] wrappedDEKLen uint16 BE
	// [26:98] wrappedDEK (72B slot)
	// [98:100] sealedMetaLen uint16 BE
	// [100:176] sealedMeta (76B slot: 12B nonce + 40B meta + 16B tag = 68B)
	encHeaderSize    = 176
	encDiskChunkSize = encChunkSize + encGCMTagSize
)

// StoreOptions configures an attachment Store.
type StoreOptions struct {
	RootDir        string
	DB             *sqlite.Store
	Ring           *secrets.KeyRing
	EncryptContent bool
	HMACAddressing bool
	DefaultMaxSize int64
	DefaultTTL     time.Duration
	Clock          clock.Clock
	IDs            *ids.Generator
	Random         rnd.Source
}

// PutOptions configures a single Put operation.
type PutOptions struct {
	MaxSize int64
	Type    string
	TTL     time.Duration
	Owner   string
}

// Info describes stored blob metadata.
type Info struct {
	Ref         Ref    `json:"ref"`
	CreatedAtNs int64  `json:"created_at_ns"`
	Encrypted   bool   `json:"encrypted"`
	KeyID       uint32 `json:"key_id,omitempty"`
	RefCount    int    `json:"ref_count"`
}

// VerifyReport summarizes Store.Verify checks.
type VerifyReport struct {
	Checked int      `json:"checked"`
	Missing []string `json:"missing,omitempty"`
	Corrupt []string `json:"corrupt,omitempty"`
}

// MetricsSnapshot captures counters from Store.
type MetricsSnapshot struct {
	PutBytes    int64
	DedupeHits  int64
	OpenCount   int64
	GCDeleted   int64
	MissingHits int64
}

// Lease tracks a temporary pending hold on an unlinked blob.
type Lease struct {
	store   *Store
	sha256  string
	ownerID string
	once    sync.Once
}

// Release frees the pending lease early.
func (l *Lease) Release(ctx context.Context) error {
	if l == nil || l.store == nil {
		return nil
	}
	var releaseErr error
	l.once.Do(func() {
		releaseErr = l.store.Unlink(ctx, "pending", l.ownerID)
	})
	return releaseErr
}

// Store persists content-addressed attachments on disk and metadata/links in SQLite.
type Store struct {
	root           string
	db             *sqlite.Store
	ring           *secrets.KeyRing
	encryptContent bool
	hmacAddressing bool
	defaultMax     int64
	defaultTTL     time.Duration
	clk            clock.Clock
	ids            *ids.Generator
	src            rnd.Source

	mu      sync.Mutex
	gcMu    sync.RWMutex
	metrics MetricsSnapshot
}

// NewStore initializes the blob filesystem directories and returns a Store.
func NewStore(opts StoreOptions) (*Store, error) {
	if strings.TrimSpace(opts.RootDir) == "" {
		return nil, errs.New(errs.KindValidation, "blob.empty_root", "blob root directory must not be empty")
	}
	if opts.DB == nil {
		return nil, errs.New(errs.KindValidation, "blob.nil_db", "sqlite store must not be nil")
	}
	if opts.EncryptContent && opts.Ring == nil {
		return nil, errs.New(errs.KindValidation, "blob.missing_keyring", "keyring is required when EncryptContent is enabled")
	}
	if opts.HMACAddressing && (!opts.EncryptContent || opts.Ring == nil) {
		return nil, errs.New(errs.KindValidation, "blob.hmac_requires_encryption", "HMACAddressing requires EncryptContent and a KeyRing")
	}
	clk := opts.Clock
	if clk == nil {
		clk = clock.Real()
	}
	src := opts.Random
	if src == nil {
		src = rnd.Crypto()
	}
	idGen := opts.IDs
	if idGen == nil {
		idGen = ids.NewGenerator(clk, src)
	}
	maxSz := opts.DefaultMaxSize
	if maxSz <= 0 {
		maxSz = defaultMaxBlobSize
	}
	ttl := opts.DefaultTTL
	if ttl <= 0 {
		ttl = defaultLeaseTTL
	}
	tmpDir := filepath.Join(opts.RootDir, "blobs", "tmp")
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		return nil, errs.Wrap(errs.KindInternal, "blob.mkdir_failed", "create blob tmp directory", err)
	}
	return &Store{
		root:           opts.RootDir,
		db:             opts.DB,
		ring:           opts.Ring,
		encryptContent: opts.EncryptContent,
		hmacAddressing: opts.HMACAddressing,
		defaultMax:     maxSz,
		defaultTTL:     ttl,
		clk:            clk,
		ids:            idGen,
		src:            src,
	}, nil
}

// Put streams r into a temp file while hashing (and optionally chunk-encrypting), deduplicates, and records a pending lease.
func (s *Store) Put(ctx context.Context, r io.Reader, opts PutOptions) (Ref, *Lease, error) {
	if r == nil {
		return Ref{}, nil, errs.New(errs.KindValidation, "blob.nil_reader", "reader must not be nil")
	}
	maxSz := opts.MaxSize
	if maxSz <= 0 {
		maxSz = s.defaultMax
	}
	mediaType := strings.TrimSpace(opts.Type)
	if mediaType == "" {
		mediaType = "application/octet-stream"
	}
	ttl := opts.TTL
	if ttl <= 0 {
		ttl = s.defaultTTL
	}

	leaseID, err := s.ids.New()
	if err != nil {
		return Ref{}, nil, errs.Wrap(errs.KindInternal, "blob.id_failed", "generate temp id", err)
	}
	tmpPath := filepath.Join(s.root, "blobs", "tmp", leaseID.String()+".part")
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600) // #nosec G304 -- internal UUID-named temp path under store root
	if err != nil {
		return Ref{}, nil, errs.Wrap(errs.KindInternal, "blob.tmp_create", "create temp blob file", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = f.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	var (
		totalBytes int64
		digest     [32]byte
		keyID      uint32
	)
	if s.encryptContent {
		keyID, digest, totalBytes, err = s.streamEncryptToFile(ctx, f, r, maxSz)
	} else {
		digest, totalBytes, err = s.streamPlainToFile(ctx, f, r, maxSz)
	}
	if err != nil {
		return Ref{}, nil, err
	}
	if err := f.Sync(); err != nil {
		return Ref{}, nil, errs.Wrap(errs.KindInternal, "blob.fsync_failed", "fsync temp blob", err)
	}
	if err := f.Close(); err != nil {
		return Ref{}, nil, errs.Wrap(errs.KindInternal, "blob.close_failed", "close temp blob", err)
	}

	ref := Ref{
		SHA256: digest,
		Size:   totalBytes,
		Type:   mediaType,
	}
	hexHash := ref.Hex()
	finalPath, err := s.blobPath(hexHash)
	if err != nil {
		return Ref{}, nil, err
	}
	if err := os.MkdirAll(filepath.Dir(finalPath), 0o700); err != nil {
		return Ref{}, nil, errs.Wrap(errs.KindInternal, "blob.mkdir_failed", "create shard directory", err)
	}

	// Coordinate dedupe move + DB ref insertion against GC so GC cannot delete a newly
	// deduplicated blob before its pending lease row is committed.
	s.gcMu.RLock()
	defer s.gcMu.RUnlock()

	deduped := false
	if _, statErr := os.Stat(finalPath); statErr == nil {
		deduped = true
		_ = os.Remove(tmpPath)
	} else if renameErr := os.Rename(tmpPath, finalPath); renameErr != nil {
		if _, statErr2 := os.Stat(finalPath); statErr2 == nil {
			deduped = true
			_ = os.Remove(tmpPath)
		} else {
			return Ref{}, nil, errs.Wrap(errs.KindInternal, "blob.rename_failed", "move blob into place", renameErr)
		}
	}
	cleanup = false

	now := s.clk.Now().UTC()
	nowNs := now.UnixNano()
	expiresNs := now.Add(ttl).UnixNano()
	ownerTag := strings.TrimSpace(opts.Owner)
	if ownerTag == "" {
		ownerTag = "lease"
	}
	ownerID := fmt.Sprintf("%s:%s:%d", ownerTag, leaseID.String(), expiresNs)

	err = s.db.Submit(ctx, sqlite.Unit{
		Flow: "_blobs",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO blobs(sha256, size_bytes, media_type, enc_key_id, created_at_ns)
				 VALUES (?, ?, ?, ?, ?) ON CONFLICT(sha256) DO NOTHING`,
				hexHash, ref.Size, ref.Type, int64(keyID), nowNs,
			); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx,
				`INSERT INTO blob_refs(sha256, owner_kind, owner_id, created_at_ns)
				 VALUES (?, 'pending', ?, ?) ON CONFLICT(sha256, owner_kind, owner_id) DO NOTHING`,
				hexHash, ownerID, nowNs,
			)
			return err
		},
	})
	if err != nil {
		return Ref{}, nil, errs.Wrap(errs.KindInternal, "blob.db_record_failed", "record blob metadata", err)
	}

	s.mu.Lock()
	s.metrics.PutBytes += totalBytes
	if deduped {
		s.metrics.DedupeHits++
	}
	s.mu.Unlock()

	return ref, &Lease{store: s, sha256: hexHash, ownerID: ownerID}, nil
}

// Open returns a seekable reader over the plaintext bytes of ref.
func (s *Store) Open(ctx context.Context, ref Ref) (io.ReadSeekCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	hexHash := ref.Hex()
	p, err := s.blobPath(hexHash)
	if err != nil {
		return nil, err
	}
	var encKeyID int64
	dbErr := s.db.Reader().QueryRowContext(ctx,
		`SELECT enc_key_id FROM blobs WHERE sha256 = ?`, hexHash,
	).Scan(&encKeyID)
	if dbErr != nil && !errors.Is(dbErr, sql.ErrNoRows) {
		return nil, errs.Wrap(errs.KindInternal, "blob.stat_failed", "query blob encryption metadata", dbErr)
	}

	f, err := os.Open(p) // #nosec G304 -- content-addressed path validated by store
	if err != nil {
		if os.IsNotExist(err) {
			s.mu.Lock()
			s.metrics.MissingHits++
			s.mu.Unlock()
			return nil, errs.Wrap(errs.KindNotFound, "blob.not_found", "blob file not found", err)
		}
		return nil, errs.Wrap(errs.KindInternal, "blob.open_failed", "open blob file", err)
	}

	var magicBuf [len(encMagic)]byte
	n, _ := io.ReadFull(f, magicBuf[:])
	if _, serr := f.Seek(0, io.SeekStart); serr != nil {
		_ = f.Close()
		return nil, errs.Wrap(errs.KindInternal, "blob.seek_failed", "rewind blob file", serr)
	}
	hasMagic := n == len(encMagic) && string(magicBuf[:]) == encMagic

	if errors.Is(dbErr, sql.ErrNoRows) {
		if s.encryptContent && !hasMagic {
			_ = f.Close()
			return nil, errs.New(errs.KindInternal, "blob.encryption_downgrade", "uncataloged blob lacks required encryption header")
		}
	} else {
		if encKeyID > 0 && !hasMagic {
			_ = f.Close()
			return nil, errs.New(errs.KindInternal, "blob.encryption_downgrade", "catalog expects encrypted blob but file lacks encryption header")
		}
		if encKeyID == 0 && hasMagic {
			_ = f.Close()
			return nil, errs.New(errs.KindInternal, "blob.encryption_mismatch", "catalog expects plaintext blob but file has encryption header")
		}
	}

	s.mu.Lock()
	s.metrics.OpenCount++
	s.mu.Unlock()

	if hasMagic {
		return s.openEncrypted(f, ref)
	}
	return f, nil
}

// Stat returns metadata and reference count for ref.
func (s *Store) Stat(ctx context.Context, ref Ref) (Info, error) {
	hexHash := ref.Hex()
	var (
		sizeBytes int64
		mediaType string
		encKeyID  int64
		createdNs int64
		refCount  int
	)
	err := s.db.Reader().QueryRowContext(ctx,
		`SELECT b.size_bytes, b.media_type, b.enc_key_id, b.created_at_ns,
		        (SELECT COUNT(*) FROM blob_refs r WHERE r.sha256 = b.sha256)
		   FROM blobs b WHERE b.sha256 = ?`, hexHash,
	).Scan(&sizeBytes, &mediaType, &encKeyID, &createdNs, &refCount)
	if errors.Is(err, sql.ErrNoRows) {
		return Info{}, errs.New(errs.KindNotFound, "blob.not_found", "blob not recorded in catalog")
	}
	if err != nil {
		return Info{}, errs.Wrap(errs.KindInternal, "blob.stat_failed", "query blob metadata", err)
	}
	return Info{
		Ref:         Ref{SHA256: ref.SHA256, Size: sizeBytes, Type: mediaType},
		CreatedAtNs: createdNs,
		Encrypted:   encKeyID > 0,
		KeyID:       uint32(encKeyID), // #nosec G115 -- SQLite stores uint32 encryption key ID as int64
		RefCount:    refCount,
	}, nil
}

// Link attaches permanent references inside a caller-managed writer transaction.
func (s *Store) Link(tx *sql.Tx, ownerKind, ownerID string, refs []Ref) error {
	if tx == nil {
		return errs.New(errs.KindValidation, "blob.nil_tx", "transaction must not be nil")
	}
	return s.linkInTx(context.Background(), tx, ownerKind, ownerID, refs)
}

// LinkOwner attaches permanent references via the Store's SQLite writer.
func (s *Store) LinkOwner(ctx context.Context, ownerKind, ownerID string, refs []Ref) error {
	if len(refs) == 0 {
		return nil
	}
	return s.db.Submit(ctx, sqlite.Unit{
		Flow: "_blobs",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			return s.linkInTx(ctx, tx, ownerKind, ownerID, refs)
		},
	})
}

func (s *Store) linkInTx(ctx context.Context, tx *sql.Tx, ownerKind, ownerID string, refs []Ref) error {
	if ownerKind == "" || ownerID == "" {
		return errs.New(errs.KindValidation, "blob.invalid_owner", "owner_kind and owner_id are required")
	}
	nowNs := s.clk.Now().UTC().UnixNano()
	for _, r := range refs {
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO blob_refs(sha256, owner_kind, owner_id, created_at_ns)
			 VALUES (?, ?, ?, ?) ON CONFLICT(sha256, owner_kind, owner_id) DO NOTHING`,
			r.Hex(), ownerKind, ownerID, nowNs,
		); err != nil {
			return err
		}
	}
	return nil
}

// UnlinkTx removes references inside a caller-managed writer transaction.
func (s *Store) UnlinkTx(ctx context.Context, tx *sql.Tx, ownerKind, ownerID string) error {
	if tx == nil {
		return errs.New(errs.KindValidation, "blob.nil_tx", "transaction must not be nil")
	}
	_, err := tx.ExecContext(ctx,
		`DELETE FROM blob_refs WHERE owner_kind = ? AND owner_id = ?`,
		ownerKind, ownerID,
	)
	return err
}

// Unlink removes all blob references held by (ownerKind, ownerID).
func (s *Store) Unlink(ctx context.Context, ownerKind, ownerID string) error {
	return s.db.Submit(ctx, sqlite.Unit{
		Flow: "_blobs",
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			return s.UnlinkTx(ctx, tx, ownerKind, ownerID)
		},
	})
}

// GC expires stale pending leases and deletes unreferenced blobs older than grace.
func (s *Store) GC(ctx context.Context, grace time.Duration) (int, error) {
	if grace < 0 {
		grace = 0
	}
	now := s.clk.Now().UTC()
	nowNs := now.UnixNano()
	cutoffNs := now.Add(-grace).UnixNano()

	type pendingRow struct {
		sha256  string
		ownerID string
	}
	rows, err := s.db.Reader().QueryContext(ctx,
		`SELECT sha256, owner_id FROM blob_refs WHERE owner_kind = 'pending'`,
	)
	if err != nil {
		return 0, errs.Wrap(errs.KindInternal, "blob.gc_query_pending", "query pending leases", err)
	}
	var expired []pendingRow
	for rows.Next() {
		var r pendingRow
		if err := rows.Scan(&r.sha256, &r.ownerID); err != nil {
			_ = rows.Close()
			return 0, errs.Wrap(errs.KindInternal, "blob.gc_scan_pending", "scan pending lease", err)
		}
		if parseLeaseExpiry(r.ownerID) <= nowNs {
			expired = append(expired, r)
		}
	}
	_ = rows.Close()

	s.gcMu.Lock()
	defer s.gcMu.Unlock()

	deleted := 0
	err = s.db.Submit(ctx, sqlite.Unit{
		Flow: "_blobs_gc",
		Prio: sqlite.PrioLow,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			for _, p := range expired {
				if _, err := tx.ExecContext(ctx,
					`DELETE FROM blob_refs WHERE sha256 = ? AND owner_kind = 'pending' AND owner_id = ?`,
					p.sha256, p.ownerID,
				); err != nil {
					return err
				}
			}

			candRows, err := tx.QueryContext(ctx,
				`SELECT b.sha256 FROM blobs b
				 WHERE b.created_at_ns <= ?
				   AND NOT EXISTS (SELECT 1 FROM blob_refs r WHERE r.sha256 = b.sha256)`,
				cutoffNs,
			)
			if err != nil {
				return err
			}
			var candidates []string
			for candRows.Next() {
				var sha string
				if err := candRows.Scan(&sha); err != nil {
					_ = candRows.Close()
					return err
				}
				candidates = append(candidates, sha)
			}
			_ = candRows.Close()

			for _, sha := range candidates {
				bp, pathErr := s.blobPath(sha)
				if pathErr != nil {
					// Never touch disk or panic for corrupt catalog sha256 entries.
					continue
				}
				var stillLinked int
				if err := tx.QueryRowContext(ctx,
					`SELECT COUNT(*) FROM blob_refs WHERE sha256 = ?`, sha,
				).Scan(&stillLinked); err != nil {
					return err
				}
				if stillLinked > 0 {
					continue
				}
				if _, err := tx.ExecContext(ctx, `DELETE FROM blobs WHERE sha256 = ?`, sha); err != nil {
					return err
				}
				if err := os.Remove(bp); err != nil && !os.IsNotExist(err) {
					return err
				}
				deleted++
			}
			return nil
		},
	})
	if err != nil {
		return 0, errs.Wrap(errs.KindInternal, "blob.gc_failed", "run blob GC", err)
	}
	s.mu.Lock()
	s.metrics.GCDeleted += int64(deleted)
	s.mu.Unlock()
	return deleted, nil
}

// Verify checks every cataloged blob exists on disk and passes digest verification.
func (s *Store) Verify(ctx context.Context) (VerifyReport, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `SELECT sha256, size_bytes, enc_key_id FROM blobs ORDER BY sha256`)
	if err != nil {
		return VerifyReport{}, errs.Wrap(errs.KindInternal, "blob.verify_query", "query blobs for verify", err)
	}
	type item struct {
		sha      string
		size     int64
		encKeyID int64
	}
	var items []item
	for rows.Next() {
		var it item
		if err := rows.Scan(&it.sha, &it.size, &it.encKeyID); err != nil {
			_ = rows.Close()
			return VerifyReport{}, err
		}
		items = append(items, it)
	}
	_ = rows.Close()

	var rep VerifyReport
	for _, it := range items {
		rep.Checked++
		rawHash, err := hex.DecodeString(it.sha)
		if err != nil || len(rawHash) != 32 {
			rep.Corrupt = append(rep.Corrupt, it.sha)
			continue
		}
		var h hash.Hash
		var addrKey []byte
		if s.hmacAddressing && it.encKeyID > 0 {
			if s.ring == nil {
				rep.Corrupt = append(rep.Corrupt, it.sha)
				continue
			}
			mk, ok := s.ring.Get(uint32(it.encKeyID)) // #nosec G115 -- SQLite stores uint32 encryption key ID as int64
			if !ok {
				rep.Corrupt = append(rep.Corrupt, it.sha)
				continue
			}
			addrKey = blobAddressKey(mk.Key[:])
			mk.Zero()
			h = hmac.New(sha256.New, addrKey)
		} else {
			h = sha256.New()
		}
		var ref Ref
		copy(ref.SHA256[:], rawHash)
		ref.Size = it.size
		rc, err := s.Open(ctx, ref)
		if err != nil {
			secrets.ZeroBytes(addrKey)
			if errs.HasKind(err, errs.KindNotFound) {
				rep.Missing = append(rep.Missing, it.sha)
			} else {
				rep.Corrupt = append(rep.Corrupt, it.sha)
			}
			continue
		}
		n, copyErr := io.Copy(h, rc)
		_ = rc.Close()
		sumBytes := h.Sum(nil)
		secrets.ZeroBytes(addrKey)
		if copyErr != nil || n != it.size || !hmac.Equal(sumBytes, rawHash) {
			rep.Corrupt = append(rep.Corrupt, it.sha)
		}
	}
	return rep, nil
}

// Metrics returns a point-in-time copy of Store metrics.
func (s *Store) Metrics() MetricsSnapshot {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.metrics
}

func (s *Store) blobPath(hexHash string) (string, error) {
	if len(hexHash) != 64 {
		return "", errs.New(errs.KindValidation, "blob.invalid_sha256", "blob sha256 must be 64 lowercase hex characters")
	}
	for i := 0; i < len(hexHash); i++ {
		c := hexHash[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return "", errs.New(errs.KindValidation, "blob.invalid_sha256", "blob sha256 must be 64 lowercase hex characters")
		}
	}
	return filepath.Join(s.root, "blobs", "sha256", hexHash[0:2], hexHash[2:4], hexHash), nil
}

func parseLeaseExpiry(ownerID string) int64 {
	idx := strings.LastIndexByte(ownerID, ':')
	if idx < 0 || idx+1 >= len(ownerID) {
		return 0
	}
	v, err := strconv.ParseInt(ownerID[idx+1:], 10, 64)
	if err != nil {
		return 0
	}
	return v
}

func (s *Store) streamPlainToFile(ctx context.Context, dst *os.File, src io.Reader, maxSz int64) ([32]byte, int64, error) {
	var zero [32]byte
	h := sha256.New()
	buf := make([]byte, 64*1024)
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return zero, 0, err
		}
		n, rerr := src.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > maxSz {
				return zero, 0, errs.New(errs.KindValidation, "blob.too_large", fmt.Sprintf("blob exceeds max size %d bytes", maxSz))
			}
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return zero, 0, errs.Wrap(errs.KindInternal, "blob.write_failed", "write temp blob", werr)
			}
			_, _ = h.Write(buf[:n])
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return zero, 0, errs.Wrap(errs.KindInternal, "blob.read_failed", "read blob input", rerr)
		}
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, total, nil
}

func (s *Store) streamEncryptToFile(ctx context.Context, dst *os.File, src io.Reader, maxSz int64) (uint32, [32]byte, int64, error) {
	var zero [32]byte
	mk := s.ring.Active()
	if mk.ID == 0 {
		return 0, zero, 0, errs.New(errs.KindInternal, "blob.missing_key", "active encryption key missing")
	}
	defer mk.Zero()

	dek, err := s.src.Bytes(32)
	if err != nil {
		return 0, zero, 0, errs.Wrap(errs.KindInternal, "blob.rng_failed", "generate blob DEK", err)
	}
	defer secrets.ZeroBytes(dek)

	fileNonce, err := s.src.Bytes(encNonceSize)
	if err != nil {
		return 0, zero, 0, errs.Wrap(errs.KindInternal, "blob.rng_failed", "generate file nonce", err)
	}

	wrappedDEK, err := sealAESGCM(mk.Key[:], dek, dekWrapAAD(mk.ID, fileNonce), s.src)
	if err != nil {
		return 0, zero, 0, errs.Wrap(errs.KindInternal, "blob.wrap_failed", "wrap blob DEK", err)
	}

	var emptyHdr [encHeaderSize]byte
	if _, err := dst.Write(emptyHdr[:]); err != nil {
		return 0, zero, 0, errs.Wrap(errs.KindInternal, "blob.write_failed", "reserve encrypted header", err)
	}

	block, err := aes.NewCipher(dek)
	if err != nil {
		return 0, zero, 0, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return 0, zero, 0, err
	}

	var h hash.Hash
	if s.hmacAddressing {
		addrKey := blobAddressKey(mk.Key[:])
		defer secrets.ZeroBytes(addrKey)
		h = hmac.New(sha256.New, addrKey)
	} else {
		h = sha256.New()
	}
	plainBuf := make([]byte, encChunkSize)
	var (
		total    int64
		chunkIdx uint64
		filled   int
	)
	flushChunk := func(chunk []byte) error {
		nonce := chunkNonce(fileNonce, chunkIdx)
		aad := chunkAAD(chunkIdx, fileNonce)
		sealed := gcm.Seal(nil, nonce, chunk, aad)
		if _, werr := dst.Write(sealed); werr != nil {
			return errs.Wrap(errs.KindInternal, "blob.write_failed", "write encrypted chunk", werr)
		}
		chunkIdx++
		return nil
	}

	for {
		if err := ctx.Err(); err != nil {
			return 0, zero, 0, err
		}
		n, rerr := src.Read(plainBuf[filled:])
		if n > 0 {
			total += int64(n)
			if total > maxSz {
				return 0, zero, 0, errs.New(errs.KindValidation, "blob.too_large", fmt.Sprintf("blob exceeds max size %d bytes", maxSz))
			}
			_, _ = h.Write(plainBuf[filled : filled+n])
			filled += n
			if filled == encChunkSize {
				if err := flushChunk(plainBuf[:filled]); err != nil {
					return 0, zero, 0, err
				}
				filled = 0
			}
		}
		if rerr == io.EOF {
			if filled > 0 || total == 0 {
				if err := flushChunk(plainBuf[:filled]); err != nil {
					return 0, zero, 0, err
				}
			}
			break
		}
		if rerr != nil {
			return 0, zero, 0, errs.Wrap(errs.KindInternal, "blob.read_failed", "read blob input", rerr)
		}
	}

	var digest [32]byte
	copy(digest[:], h.Sum(nil))

	var meta [40]byte
	binary.BigEndian.PutUint64(meta[0:8], uint64(total))
	copy(meta[8:40], digest[:])
	sealedMeta, err := sealAESGCM(dek, meta[:], metaAAD(mk.ID, fileNonce), s.src)
	if err != nil {
		return 0, zero, 0, errs.Wrap(errs.KindInternal, "blob.meta_seal_failed", "seal encrypted metadata", err)
	}

	var hdr [encHeaderSize]byte
	copy(hdr[0:8], encMagic)
	binary.BigEndian.PutUint32(hdr[8:12], mk.ID)
	copy(hdr[12:24], fileNonce)
	binary.BigEndian.PutUint16(hdr[24:26], uint16(len(wrappedDEK))) // #nosec G115 -- fixed-size AES-GCM wrapped DEK slot (<= 72 bytes)
	copy(hdr[26:98], wrappedDEK)
	binary.BigEndian.PutUint16(hdr[98:100], uint16(len(sealedMeta))) // #nosec G115 -- fixed-size AES-GCM metadata slot (<= 76 bytes)
	copy(hdr[100:176], sealedMeta)

	if _, err := dst.WriteAt(hdr[:], 0); err != nil {
		return 0, zero, 0, errs.Wrap(errs.KindInternal, "blob.header_write", "write encrypted header", err)
	}
	return mk.ID, digest, total, nil
}

func (s *Store) openEncrypted(f *os.File, ref Ref) (io.ReadSeekCloser, error) {
	if s.ring == nil {
		_ = f.Close()
		return nil, errs.New(errs.KindInternal, "blob.missing_keyring", "cannot open encrypted blob without keyring")
	}
	var hdr [encHeaderSize]byte
	if _, err := io.ReadFull(f, hdr[:]); err != nil {
		_ = f.Close()
		return nil, errs.Wrap(errs.KindInternal, "blob.corrupt_header", "read encrypted blob header", err)
	}
	keyID := binary.BigEndian.Uint32(hdr[8:12])
	fileNonce := append([]byte(nil), hdr[12:24]...)
	wrappedLen := int(binary.BigEndian.Uint16(hdr[24:26]))
	sealedMetaLen := int(binary.BigEndian.Uint16(hdr[98:100]))
	if wrappedLen <= 0 || wrappedLen > encWrappedSlot || sealedMetaLen <= 0 || sealedMetaLen > 76 {
		_ = f.Close()
		return nil, errs.New(errs.KindInternal, "blob.corrupt_header", "invalid encrypted header lengths")
	}

	mk, ok := s.ring.Get(keyID)
	if !ok {
		_ = f.Close()
		return nil, errs.New(errs.KindInternal, "blob.unknown_key_id", fmt.Sprintf("master key id %d not in keyring", keyID))
	}
	defer mk.Zero()

	dek, err := openAESGCM(mk.Key[:], hdr[26:26+wrappedLen], dekWrapAAD(keyID, fileNonce))
	if err != nil {
		_ = f.Close()
		return nil, errs.Wrap(errs.KindInternal, "blob.unwrap_failed", "unwrap blob DEK", err)
	}
	meta, err := openAESGCM(dek, hdr[100:100+sealedMetaLen], metaAAD(keyID, fileNonce))
	if err != nil || len(meta) != 40 {
		secrets.ZeroBytes(dek)
		_ = f.Close()
		return nil, errs.Wrap(errs.KindInternal, "blob.corrupt_meta", "decrypt blob metadata", err)
	}

	plainSize := int64(binary.BigEndian.Uint64(meta[0:8]))
	if !bytes.Equal(meta[8:40], ref.SHA256[:]) {
		secrets.ZeroBytes(dek)
		_ = f.Close()
		return nil, errs.New(errs.KindInternal, "blob.digest_mismatch", "encrypted blob header digest mismatch")
	}

	block, err := aes.NewCipher(dek)
	secrets.ZeroBytes(dek)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		_ = f.Close()
		return nil, err
	}

	return &encryptedReadSeeker{
		f:         f,
		gcm:       gcm,
		fileNonce: fileNonce,
		size:      plainSize,
	}, nil
}

type encryptedReadSeeker struct {
	f         *os.File
	gcm       cipher.AEAD
	fileNonce []byte
	size      int64
	pos       int64
	chunkIdx  int64
	chunkBuf  []byte
	hasChunk  bool
}

func (e *encryptedReadSeeker) Read(p []byte) (int, error) {
	if e.pos >= e.size {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}
	idx := e.pos / encChunkSize
	if !e.hasChunk || e.chunkIdx != idx {
		if err := e.loadChunk(idx); err != nil {
			return 0, err
		}
	}
	inChunk := int(e.pos % encChunkSize)
	n := copy(p, e.chunkBuf[inChunk:])
	e.pos += int64(n)
	return n, nil
}

func (e *encryptedReadSeeker) loadChunk(idx int64) error {
	if idx < 0 {
		return errs.New(errs.KindInternal, "blob.invalid_chunk_index", "negative chunk index")
	}
	startPlain := idx * encChunkSize
	plainLen := e.size - startPlain
	if plainLen > encChunkSize {
		plainLen = encChunkSize
	}
	if plainLen < 0 {
		plainLen = 0
	}
	diskOff := int64(encHeaderSize) + idx*int64(encDiskChunkSize)
	ctBuf := make([]byte, int(plainLen)+encGCMTagSize)
	if _, err := e.f.Seek(diskOff, io.SeekStart); err != nil {
		return err
	}
	if _, err := io.ReadFull(e.f, ctBuf); err != nil {
		return err
	}
	uidx := uint64(idx) // #nosec G115 -- idx >= 0 checked above
	plain, err := e.gcm.Open(nil, chunkNonce(e.fileNonce, uidx), ctBuf, chunkAAD(uidx, e.fileNonce))
	if err != nil {
		return errs.Wrap(errs.KindInternal, "blob.chunk_decrypt_failed", "decrypt blob chunk", err)
	}
	e.chunkIdx = idx
	e.chunkBuf = plain
	e.hasChunk = true
	return nil
}

func (e *encryptedReadSeeker) Seek(offset int64, whence int) (int64, error) {
	var next int64
	switch whence {
	case io.SeekStart:
		next = offset
	case io.SeekCurrent:
		next = e.pos + offset
	case io.SeekEnd:
		next = e.size + offset
	default:
		return 0, errs.New(errs.KindValidation, "blob.invalid_whence", "invalid seek whence")
	}
	if next < 0 {
		return 0, errs.New(errs.KindValidation, "blob.negative_seek", "negative seek position")
	}
	e.pos = next
	return next, nil
}

func (e *encryptedReadSeeker) Close() error {
	e.chunkBuf = nil
	e.hasChunk = false
	return e.f.Close()
}

func sealAESGCM(key, plaintext, aad []byte, src rnd.Source) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce, err := src.Bytes(encNonceSize)
	if err != nil {
		return nil, err
	}
	out := make([]byte, encNonceSize, encNonceSize+len(plaintext)+gcm.Overhead())
	copy(out, nonce)
	return gcm.Seal(out, nonce, plaintext, aad), nil
}

func openAESGCM(key, payload, aad []byte) ([]byte, error) {
	if len(payload) < encNonceSize+encGCMTagSize {
		return nil, errors.New("ciphertext too short")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, payload[:encNonceSize], payload[encNonceSize:], aad)
}

func dekWrapAAD(keyID uint32, fileNonce []byte) []byte {
	out := make([]byte, 8+4+len(fileNonce))
	copy(out[:8], "jcbdek01")
	binary.BigEndian.PutUint32(out[8:12], keyID)
	copy(out[12:], fileNonce)
	return out
}

func metaAAD(keyID uint32, fileNonce []byte) []byte {
	out := make([]byte, 8+4+len(fileNonce))
	copy(out[:8], "jcbmet01")
	binary.BigEndian.PutUint32(out[8:12], keyID)
	copy(out[12:], fileNonce)
	return out
}

func chunkNonce(fileNonce []byte, chunkIdx uint64) []byte {
	out := make([]byte, encNonceSize)
	copy(out, fileNonce)
	var ctr [8]byte
	binary.BigEndian.PutUint64(ctr[:], chunkIdx)
	for i := 0; i < 8; i++ {
		out[encNonceSize-8+i] ^= ctr[i]
	}
	return out
}

func blobAddressKey(masterKey []byte) []byte {
	mac := hmac.New(sha256.New, masterKey)
	_, _ = mac.Write([]byte("joy-connect-blob-address-v1"))
	return mac.Sum(nil)
}

func chunkAAD(chunkIdx uint64, fileNonce []byte) []byte {
	out := make([]byte, 8+len(fileNonce))
	binary.BigEndian.PutUint64(out[:8], chunkIdx)
	copy(out[8:], fileNonce)
	return out
}
