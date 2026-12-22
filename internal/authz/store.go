// SPDX-License-Identifier: MPL-2.0

package authz

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

// Store persists custom roles and principal role bindings in the SQLite control plane.
type Store struct {
	db  *sqlite.Store
	clk clock.Clock
	idg *ids.Generator
}

// NewStore creates an authz Store backed by db.
func NewStore(db *sqlite.Store, clk clock.Clock, idg *ids.Generator) (*Store, error) {
	if db == nil {
		return nil, errs.New(errs.KindValidation, "nil_sqlite_store", "sqlite store must not be nil")
	}
	if clk == nil {
		clk = clock.Real()
	}
	if idg == nil {
		idg = ids.NewGenerator(clk, nil)
	}
	return &Store{db: db, clk: clk, idg: idg}, nil
}

// SeedBuiltInRoles ensures all six immutable built-in roles exist in SQLite.
func (s *Store) SeedBuiltInRoles(ctx context.Context) error {
	roles := BuiltInRoles()
	now := s.clk.Now().UnixNano()
	return s.db.Submit(ctx, sqlite.Unit{
		Flow: "_authz",
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			for _, r := range roles {
				permsJSON, err := json.Marshal(r.Permissions)
				if err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `
					INSERT INTO roles(name, description, built_in, permissions_json, revision, created_at_ns, updated_at_ns)
					VALUES(?, ?, 1, ?, 1, ?, ?)
					ON CONFLICT(name) DO UPDATE SET
						description      = excluded.description,
						built_in         = 1,
						permissions_json = excluded.permissions_json,
						updated_at_ns    = excluded.updated_at_ns
				`, r.Name, r.Description, string(permsJSON), now, now); err != nil {
					return errs.Wrap(errs.KindInternal, "seed_role_failed", fmt.Sprintf("seed role %q", r.Name), err)
				}
			}
			return nil
		},
	})
}

// CreateRole validates and inserts a new custom role.
func (s *Store) CreateRole(ctx context.Context, r Role) error {
	if err := validateCustomRole(r); err != nil {
		return err
	}
	if _, builtIn := BuiltInRoles()[r.Name]; builtIn {
		return errs.New(errs.KindConflict, "builtin_role_immutable", fmt.Sprintf("cannot create built-in role %q", r.Name))
	}
	permsJSON, err := json.Marshal(r.Permissions)
	if err != nil {
		return err
	}
	now := s.clk.Now().UnixNano()

	return s.db.Submit(ctx, sqlite.Unit{
		Flow: "_authz",
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			var existing int
			err := tx.QueryRowContext(ctx, `SELECT 1 FROM roles WHERE name = ?`, r.Name).Scan(&existing)
			if err == nil {
				return errs.New(errs.KindConflict, "role_exists", fmt.Sprintf("role %q already exists", r.Name))
			}
			if err != sql.ErrNoRows {
				return errs.Wrap(errs.KindInternal, "role_lookup_failed", "check existing role", err)
			}
			_, err = tx.ExecContext(ctx, `
				INSERT INTO roles(name, description, built_in, permissions_json, revision, created_at_ns, updated_at_ns)
				VALUES(?, ?, 0, ?, 1, ?, ?)
			`, r.Name, r.Description, string(permsJSON), now, now)
			if err != nil {
				return errs.Wrap(errs.KindInternal, "role_insert_failed", fmt.Sprintf("insert role %q", r.Name), err)
			}
			return nil
		},
	})
}

// UpdateRole updates a custom role's description and permissions with optimistic revision checking.
func (s *Store) UpdateRole(ctx context.Context, r Role) error {
	if err := validateCustomRole(r); err != nil {
		return err
	}
	if _, builtIn := BuiltInRoles()[r.Name]; builtIn {
		return errs.New(errs.KindConflict, "builtin_role_immutable", fmt.Sprintf("built-in role %q is immutable", r.Name))
	}
	permsJSON, err := json.Marshal(r.Permissions)
	if err != nil {
		return err
	}
	now := s.clk.Now().UnixNano()

	return s.db.Submit(ctx, sqlite.Unit{
		Flow: "_authz",
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			var builtInInt int
			var curRev int
			err := tx.QueryRowContext(ctx, `SELECT built_in, revision FROM roles WHERE name = ?`, r.Name).Scan(&builtInInt, &curRev)
			if err == sql.ErrNoRows {
				return errs.New(errs.KindNotFound, "role_not_found", fmt.Sprintf("role %q not found", r.Name))
			}
			if err != nil {
				return errs.Wrap(errs.KindInternal, "role_lookup_failed", "lookup role", err)
			}
			if builtInInt != 0 {
				return errs.New(errs.KindConflict, "builtin_role_immutable", fmt.Sprintf("built-in role %q is immutable", r.Name))
			}
			if r.Revision > 0 && curRev != r.Revision {
				return errs.New(errs.KindPreconditionFailed, "revision_mismatch", "role revision conflict")
			}
			_, err = tx.ExecContext(ctx, `
				UPDATE roles SET description = ?, permissions_json = ?, revision = revision + 1, updated_at_ns = ?
				WHERE name = ? AND built_in = 0
			`, r.Description, string(permsJSON), now, r.Name)
			if err != nil {
				return errs.Wrap(errs.KindInternal, "role_update_failed", fmt.Sprintf("update role %q", r.Name), err)
			}
			return nil
		},
	})
}

// DeleteRole deletes a custom role (refuses built-in roles).
func (s *Store) DeleteRole(ctx context.Context, name string) error {
	if _, builtIn := BuiltInRoles()[name]; builtIn {
		return errs.New(errs.KindConflict, "builtin_role_immutable", fmt.Sprintf("built-in role %q cannot be deleted", name))
	}
	return s.db.Submit(ctx, sqlite.Unit{
		Flow: "_authz",
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, `DELETE FROM roles WHERE name = ? AND built_in = 0`, name)
			if err != nil {
				return errs.Wrap(errs.KindInternal, "role_delete_failed", fmt.Sprintf("delete role %q", name), err)
			}
			n, _ := res.RowsAffected()
			if n == 0 {
				return errs.New(errs.KindNotFound, "role_not_found", fmt.Sprintf("role %q not found", name))
			}
			return nil
		},
	})
}

// GetRole returns a role by name.
func (s *Store) GetRole(ctx context.Context, name string) (Role, error) {
	var r Role
	var builtInInt int
	var permsJSON string
	err := s.db.Reader().QueryRowContext(ctx,
		`SELECT name, description, built_in, permissions_json, revision FROM roles WHERE name = ?`, name).
		Scan(&r.Name, &r.Description, &builtInInt, &permsJSON, &r.Revision)
	if err == sql.ErrNoRows {
		return Role{}, errs.New(errs.KindNotFound, "role_not_found", fmt.Sprintf("role %q not found", name))
	}
	if err != nil {
		return Role{}, errs.Wrap(errs.KindInternal, "role_get_failed", "get role", err)
	}
	r.BuiltIn = builtInInt != 0
	if err := json.Unmarshal([]byte(permsJSON), &r.Permissions); err != nil {
		return Role{}, errs.Wrap(errs.KindInternal, "role_decode_failed", "decode role permissions", err)
	}
	return r, nil
}

// ListRoles returns all roles ordered by name.
func (s *Store) ListRoles(ctx context.Context) ([]Role, error) {
	rows, err := s.db.Reader().QueryContext(ctx,
		`SELECT name, description, built_in, permissions_json, revision FROM roles ORDER BY name ASC`)
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "role_list_failed", "list roles", err)
	}
	defer rows.Close()

	var out []Role
	for rows.Next() {
		var r Role
		var builtInInt int
		var permsJSON string
		if err := rows.Scan(&r.Name, &r.Description, &builtInInt, &permsJSON, &r.Revision); err != nil {
			return nil, errs.Wrap(errs.KindInternal, "role_scan_failed", "scan role", err)
		}
		r.BuiltIn = builtInInt != 0
		if err := json.Unmarshal([]byte(permsJSON), &r.Permissions); err != nil {
			return nil, errs.Wrap(errs.KindInternal, "role_decode_failed", "decode role permissions", err)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// PutBindings atomically replaces all role bindings for principalID.
func (s *Store) PutBindings(ctx context.Context, principalID string, bindings []Binding, createdBy string) error {
	if strings.TrimSpace(principalID) == "" {
		return errs.New(errs.KindValidation, "empty_principal_id", "principal_id must not be empty")
	}
	for _, b := range bindings {
		if !b.ScopeKind.Valid() {
			return errs.New(errs.KindValidation, "invalid_scope_kind", fmt.Sprintf("invalid scope kind %q", b.ScopeKind))
		}
		if b.ScopeKind != ScopeGlobal && b.ScopeValue == "" && len(b.FlowIDs) == 0 {
			return errs.New(errs.KindValidation, "empty_scope_value", fmt.Sprintf("scope %s requires a scope value", b.ScopeKind))
		}
	}

	now := s.clk.Now().UnixNano()
	return s.db.Submit(ctx, sqlite.Unit{
		Flow: "_authz",
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			// Load role permissions to reject non-global bindings on global-only roles.
			roleMap := make(map[string][]Perm)
			rows, err := tx.QueryContext(ctx, `SELECT name, permissions_json FROM roles`)
			if err != nil {
				return errs.Wrap(errs.KindInternal, "load_roles_failed", "query roles for binding check", err)
			}
			for rows.Next() {
				var name, pj string
				if err := rows.Scan(&name, &pj); err != nil {
					_ = rows.Close()
					return err
				}
				var perms []Perm
				if err := json.Unmarshal([]byte(pj), &perms); err != nil {
					_ = rows.Close()
					return err
				}
				roleMap[name] = perms
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				return err
			}
			_ = rows.Close()

			if _, err := tx.ExecContext(ctx, `DELETE FROM role_bindings WHERE principal_id = ?`, principalID); err != nil {
				return errs.Wrap(errs.KindInternal, "delete_bindings_failed", "clear existing role bindings", err)
			}

			for _, b := range bindings {
				perms, ok := roleMap[b.RoleName]
				if !ok {
					return errs.New(errs.KindValidation, "unknown_role", fmt.Sprintf("role %q does not exist", b.RoleName))
				}
				if b.ScopeKind != ScopeGlobal && !hasAnyFlowScopedPerm(perms) {
					return errs.New(errs.KindValidation, "global_only_role",
						fmt.Sprintf("role %q has only global permissions and cannot be bound with scope %s", b.RoleName, b.ScopeKind))
				}

				id := b.ID
				if id == "" {
					u, err := s.idg.New()
					if err != nil {
						return errs.Wrap(errs.KindInternal, "binding_id_failed", "generate binding id", err)
					}
					id = u.String()
				}
				scopeVal := b.ScopeValue
				if b.ScopeKind == ScopeFlows && len(b.FlowIDs) > 0 {
					scopeVal = strings.Join(b.FlowIDs, ",")
				}

				if _, err := tx.ExecContext(ctx, `
					INSERT INTO role_bindings(id, principal_id, role_name, scope_kind, scope_value, created_at_ns, created_by)
					VALUES(?, ?, ?, ?, ?, ?, ?)
				`, id, principalID, b.RoleName, string(b.ScopeKind), scopeVal, now, createdBy); err != nil {
					return errs.Wrap(errs.KindInternal, "insert_binding_failed", "insert role binding", err)
				}
			}
			return nil
		},
	})
}

// ListBindings returns all role bindings for principalID.
func (s *Store) ListBindings(ctx context.Context, principalID string) ([]Binding, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `
		SELECT id, principal_id, role_name, scope_kind, scope_value
		FROM role_bindings WHERE principal_id = ? ORDER BY id ASC
	`, principalID)
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "list_bindings_failed", "list role bindings", err)
	}
	defer rows.Close()

	var out []Binding
	for rows.Next() {
		var b Binding
		var sk string
		if err := rows.Scan(&b.ID, &b.PrincipalID, &b.RoleName, &sk, &b.ScopeValue); err != nil {
			return nil, errs.Wrap(errs.KindInternal, "scan_binding_failed", "scan role binding", err)
		}
		b.ScopeKind = ScopeKind(sk)
		if b.ScopeKind == ScopeFlows && b.ScopeValue != "" {
			b.FlowIDs = bindingFlowIDs(b)
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

func validateCustomRole(r Role) error {
	name := strings.TrimSpace(r.Name)
	if name == "" || strings.Contains(name, "*") {
		return errs.New(errs.KindValidation, "invalid_role_name", "role name must be non-empty and must not contain '*'")
	}
	for _, p := range r.Permissions {
		if strings.Contains(string(p), "*") || !IsValidPerm(p) {
			return errs.New(errs.KindValidation, "invalid_permission", fmt.Sprintf("invalid or wildcard permission %q", p))
		}
	}
	return nil
}

func hasAnyFlowScopedPerm(perms []Perm) bool {
	for _, p := range perms {
		if !IsGlobalOnlyPerm(p) {
			return true
		}
	}
	return false
}
