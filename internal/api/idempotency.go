// SPDX-License-Identifier: MPL-2.0

package api

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"strings"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

const (
	// MaxIdempotencyKeyLen is the maximum allowed Idempotency-Key header length (api.md §2.5).
	MaxIdempotencyKeyLen = 64
	defaultIdempTTL      = 24 * time.Hour
)

// IdempotencyRecord captures a cached response for (principal, route, key).
type IdempotencyRecord struct {
	PrincipalID string
	RouteID     string
	Key         string
	RequestHash string
	StatusCode  int
	Headers     map[string]string
	Body        []byte
	CreatedAt   time.Time
	ExpiresAt   time.Time
}

// IdempotencyStore persists HTTP idempotency responses in SQLite (idempotency_keys table).
type IdempotencyStore struct {
	db  *sqlite.Store
	clk clock.Clock
	ttl time.Duration
}

// NewIdempotencyStore constructs a SQLite-backed IdempotencyStore.
func NewIdempotencyStore(db *sqlite.Store, clk clock.Clock, ttl time.Duration) (*IdempotencyStore, error) {
	if db == nil {
		return nil, errs.New(errs.KindValidation, "nil_sqlite_store", "sqlite store must not be nil")
	}
	if clk == nil {
		clk = clock.Real()
	}
	if ttl <= 0 {
		ttl = defaultIdempTTL
	}
	return &IdempotencyStore{db: db, clk: clk, ttl: ttl}, nil
}

// HashIdempotentRequest hashes HTTP method, path, and raw request body bytes.
func HashIdempotentRequest(method, path string, body []byte) string {
	return HashIdempotentRequestWithQuery(method, path, "", body)
}

// HashIdempotentRequestWithQuery hashes HTTP method, path, canonicalized query string, and raw body bytes.
func HashIdempotentRequestWithQuery(method, path, rawQuery string, body []byte) string {
	canonicalQuery := rawQuery
	if rawQuery != "" {
		if vals, err := url.ParseQuery(rawQuery); err == nil {
			canonicalQuery = vals.Encode()
		}
	}
	h := sha256.New()
	h.Write([]byte(method))
	h.Write([]byte{'\n'})
	h.Write([]byte(path))
	h.Write([]byte{'\n'})
	h.Write([]byte(canonicalQuery))
	h.Write([]byte{'\n'})
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

// Lookup looks up an unexpired cached response for (principalID, routeID, key).
// Returns (nil, false, KindValidation) if the key was reused with a different requestHash.
func (s *IdempotencyStore) Lookup(ctx context.Context, principalID, routeID, key, requestHash string) (*IdempotencyRecord, bool, error) {
	if err := ValidateIdempotencyKey(key); err != nil {
		return nil, false, err
	}

	var rec IdempotencyRecord
	var hdrsJSON string
	var crNs, expNs int64
	err := s.db.Reader().QueryRowContext(ctx, `
		SELECT request_hash, status_code, response_headers_json, response_body, created_at_ns, expires_at_ns
		FROM idempotency_keys
		WHERE principal_id = ? AND route_id = ? AND key = ?
	`, principalID, routeID, key).Scan(&rec.RequestHash, &rec.StatusCode, &hdrsJSON, &rec.Body, &crNs, &expNs)
	if err == sql.ErrNoRows {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, errs.Wrap(errs.KindInternal, "idempotency_lookup_failed", "query idempotency key", err)
	}

	now := s.clk.Now().UTC()
	exp := time.Unix(0, expNs).UTC()
	if !now.Before(exp) {
		return nil, false, nil
	}
	if rec.RequestHash != requestHash {
		return nil, false, errs.New(errs.KindValidation, "idempotency_key_conflict", "Idempotency-Key reused with a different request payload")
	}

	rec.PrincipalID = principalID
	rec.RouteID = routeID
	rec.Key = key
	rec.CreatedAt = time.Unix(0, crNs).UTC()
	rec.ExpiresAt = exp
	if hdrsJSON != "" {
		_ = json.Unmarshal([]byte(hdrsJSON), &rec.Headers)
	}
	return &rec, true, nil
}

// Save stores a completed response for (rec.PrincipalID, rec.RouteID, rec.Key).
func (s *IdempotencyStore) Save(ctx context.Context, rec IdempotencyRecord) error {
	if err := ValidateIdempotencyKey(rec.Key); err != nil {
		return err
	}
	now := s.clk.Now().UTC()
	exp := now.Add(s.ttl)
	hdrs := rec.Headers
	if hdrs == nil {
		hdrs = map[string]string{}
	}
	hdrsBytes, err := json.Marshal(hdrs)
	if err != nil {
		return err
	}

	return s.db.Submit(ctx, sqlite.Unit{
		Flow: "_api",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `
				INSERT INTO idempotency_keys(
					principal_id, route_id, key, request_hash, status_code,
					response_headers_json, response_body, created_at_ns, expires_at_ns
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT(principal_id, route_id, key) DO UPDATE SET
					request_hash          = excluded.request_hash,
					status_code           = excluded.status_code,
					response_headers_json = excluded.response_headers_json,
					response_body         = excluded.response_body,
					created_at_ns         = excluded.created_at_ns,
					expires_at_ns         = excluded.expires_at_ns
			`, rec.PrincipalID, rec.RouteID, rec.Key, rec.RequestHash, rec.StatusCode,
				string(hdrsBytes), rec.Body, now.UnixNano(), exp.UnixNano())
			return err
		},
	})
}

// PruneExpired deletes expired idempotency entries and returns the number of removed rows.
func (s *IdempotencyStore) PruneExpired(ctx context.Context) (int64, error) {
	nowNs := s.clk.Now().UnixNano()
	var deleted int64
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: "_api",
		Prio: sqlite.PrioLow,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, `DELETE FROM idempotency_keys WHERE expires_at_ns <= ?`, nowNs)
			if err != nil {
				return err
			}
			deleted, _ = res.RowsAffected()
			return nil
		},
	})
	return deleted, err
}

// ValidateIdempotencyKey validates an Idempotency-Key header value.
func ValidateIdempotencyKey(key string) error {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" || len(key) > MaxIdempotencyKeyLen || trimmed != key {
		return errs.New(errs.KindBadRequest, "invalid_idempotency_key", "Idempotency-Key must be 1..64 non-padded characters")
	}
	return nil
}
