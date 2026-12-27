// SPDX-License-Identifier: MPL-2.0

package secrets

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/rnd"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

// Metadata describes a stored secret without exposing its encrypted value.
type Metadata struct {
	Name        string `json:"name"`
	KeyID       uint32 `json:"key_id"`
	Description string `json:"description,omitempty"`
	CreatedAtNs int64  `json:"created_at_ns"`
	UpdatedAtNs int64  `json:"updated_at_ns"`
	UpdatedBy   string `json:"updated_by,omitempty"`
}

// Store persists envelope-encrypted secrets in SQLite.
type Store struct {
	db   *sqlite.Store
	ring *KeyRing
	clk  clock.Clock
	src  rnd.Source
}

// NewStore constructs a secret Store backed by db and ring.
func NewStore(db *sqlite.Store, ring *KeyRing, clk clock.Clock, src rnd.Source) (*Store, error) {
	if db == nil {
		return nil, errs.New(errs.KindValidation, "nil_sqlite_store", "sqlite store must not be nil")
	}
	if ring == nil {
		return nil, errs.New(errs.KindValidation, "nil_keyring", "keyring must not be nil")
	}
	if clk == nil {
		clk = clock.Real()
	}
	if src == nil {
		src = rnd.Crypto()
	}
	return &Store{db: db, ring: ring, clk: clk, src: src}, nil
}

// Put encrypts value under the active master key and inserts or updates the secret row.
func (s *Store) Put(ctx context.Context, name string, value []byte, description, updatedBy string) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	active := s.ring.Active()
	defer active.Zero()

	env, err := Encrypt(name, value, active, s.src)
	if err != nil {
		return err
	}
	now := s.clk.Now().UnixNano()

	return s.db.Submit(ctx, sqlite.Unit{
		Flow: "_secrets",
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `
				INSERT INTO secrets(name, key_id, wrapped_dek, ciphertext, description, created_at_ns, updated_at_ns, updated_by)
				VALUES(?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT(name) DO UPDATE SET
					key_id        = excluded.key_id,
					wrapped_dek   = excluded.wrapped_dek,
					ciphertext    = excluded.ciphertext,
					description   = excluded.description,
					updated_at_ns = excluded.updated_at_ns,
					updated_by    = excluded.updated_by
			`, name, env.KeyID, env.WrappedDEK, env.Ciphertext, description, now, now, updatedBy)
			if err != nil {
				return errs.Wrap(errs.KindInternal, "secret_put_failed", fmt.Sprintf("store secret %q", name), err)
			}
			return nil
		},
	})
}

// Get retrieves and decrypts the named secret.
func (s *Store) Get(ctx context.Context, name string) ([]byte, error) {
	if err := ValidateName(name); err != nil {
		return nil, err
	}
	var env Envelope
	err := s.db.Reader().QueryRowContext(ctx,
		`SELECT key_id, wrapped_dek, ciphertext FROM secrets WHERE name = ?`, name).
		Scan(&env.KeyID, &env.WrappedDEK, &env.Ciphertext)
	if err == sql.ErrNoRows {
		return nil, errs.New(errs.KindNotFound, "secret_not_found", fmt.Sprintf("secret %q not found", name))
	}
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "secret_get_failed", fmt.Sprintf("load secret %q", name), err)
	}
	return Decrypt(name, env, s.ring)
}

// Delete removes a secret by name.
func (s *Store) Delete(ctx context.Context, name string) error {
	if err := ValidateName(name); err != nil {
		return err
	}
	return s.db.Submit(ctx, sqlite.Unit{
		Flow: "_secrets",
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, `DELETE FROM secrets WHERE name = ?`, name)
			if err != nil {
				return errs.Wrap(errs.KindInternal, "secret_delete_failed", fmt.Sprintf("delete secret %q", name), err)
			}
			n, err := res.RowsAffected()
			if err != nil {
				return errs.Wrap(errs.KindInternal, "secret_delete_rows", "check deleted secret rows", err)
			}
			if n == 0 {
				return errs.New(errs.KindNotFound, "secret_not_found", fmt.Sprintf("secret %q not found", name))
			}
			return nil
		},
	})
}

// List returns non-secret metadata for all stored secrets ordered by name.
func (s *Store) List(ctx context.Context) ([]Metadata, error) {
	rows, err := s.db.Reader().QueryContext(ctx,
		`SELECT name, key_id, description, created_at_ns, updated_at_ns, updated_by FROM secrets ORDER BY name ASC`)
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "secret_list_failed", "list secrets", err)
	}
	defer rows.Close()

	var out []Metadata
	for rows.Next() {
		var m Metadata
		if err := rows.Scan(&m.Name, &m.KeyID, &m.Description, &m.CreatedAtNs, &m.UpdatedAtNs, &m.UpdatedBy); err != nil {
			return nil, errs.Wrap(errs.KindInternal, "secret_scan_failed", "scan secret metadata", err)
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, errs.Wrap(errs.KindInternal, "secret_list_rows", "iterate secret rows", err)
	}
	return out, nil
}

// Resolve resolves a "${secret:name}" reference from the store.
// If ref is not a secret reference, it returns the literal bytes unchanged.
func (s *Store) Resolve(ctx context.Context, ref string) ([]byte, error) {
	name, isRef, err := ParseRef(ref)
	if err != nil {
		return nil, err
	}
	if !isRef {
		return []byte(ref), nil
	}
	return s.Get(ctx, name)
}

// Rekey re-wraps every stored secret DEK under newMaster atomically and activates newMaster in the ring.
func (s *Store) Rekey(ctx context.Context, newMaster MasterKey, updatedBy string) (int, error) {
	if newMaster.ID == 0 {
		return 0, errs.New(errs.KindValidation, "invalid_key_id", "new master key id must be > 0")
	}

	// Register newMaster in the ring before committing the DB transaction so concurrent Get calls
	// never observe unknown_key_id right after commit, while Put continues using the old active key
	// until SetActive promotes newMaster after commit.
	added, err := s.ring.addKeyIfAbsent(newMaster)
	if err != nil {
		return 0, err
	}

	var rewrapped int
	err = s.db.Submit(ctx, sqlite.Unit{
		Flow: "_secrets",
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			rows, err := tx.QueryContext(ctx, `SELECT name, key_id, wrapped_dek, ciphertext FROM secrets ORDER BY name ASC`)
			if err != nil {
				return errs.Wrap(errs.KindInternal, "rekey_query_failed", "query secrets for rekey", err)
			}
			type rowData struct {
				name string
				env  Envelope
			}
			var items []rowData
			for rows.Next() {
				var it rowData
				if err := rows.Scan(&it.name, &it.env.KeyID, &it.env.WrappedDEK, &it.env.Ciphertext); err != nil {
					_ = rows.Close()
					return errs.Wrap(errs.KindInternal, "rekey_scan_failed", "scan secret for rekey", err)
				}
				items = append(items, it)
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				return errs.Wrap(errs.KindInternal, "rekey_rows_failed", "iterate secrets for rekey", err)
			}
			_ = rows.Close()

			now := s.clk.Now().UnixNano()
			count := 0
			for _, it := range items {
				nextEnv, err := Rewrap(it.name, it.env, s.ring, newMaster, s.src)
				if err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx,
					`UPDATE secrets SET key_id = ?, wrapped_dek = ?, updated_at_ns = ?, updated_by = ? WHERE name = ?`,
					nextEnv.KeyID, nextEnv.WrappedDEK, now, updatedBy, it.name); err != nil {
					return errs.Wrap(errs.KindInternal, "rekey_update_failed", fmt.Sprintf("update rewrapped secret %q", it.name), err)
				}
				count++
			}
			rewrapped = count
			return nil
		},
	})
	if err != nil {
		if added {
			s.ring.removeKey(newMaster.ID)
		}
		return 0, err
	}
	if err := s.ring.SetActive(newMaster); err != nil {
		return 0, err
	}
	return rewrapped, nil
}
