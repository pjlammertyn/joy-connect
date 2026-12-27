// SPDX-License-Identifier: MPL-2.0

package auth

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/audit"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

// LoginExternal authenticates (and optionally JIT-provisions) an OIDC or LDAP user,
// synchronizes role bindings, enforces GUI access, and issues a session + CSRF token.
func (s *Service) LoginExternal(ctx context.Context, id ExternalIdentity, app, ip, userAgent string, jit bool, defaultRoles []string) (LoginResult, error) {
	source := strings.ToLower(strings.TrimSpace(id.Source))
	if source == "" {
		source = "external"
	}
	if app == "" {
		app = AppDesigner
	}
	if !validApp(app) {
		return LoginResult{}, errs.Validation("invalid application identifier", errs.FieldError{
			Pointer: "/app", Code: "invalid", Message: "app must be designer or viewer",
		})
	}
	username := strings.TrimSpace(id.Username)
	extID := strings.TrimSpace(id.ExternalID)
	if username == "" && extID == "" {
		return LoginResult{}, errs.New(errs.KindUnauthenticated, "invalid_external_identity", "external identity must contain username or external_id")
	}
	if username == "" {
		username = extID
	}

	// Look up user by (auth_source, external_id), fallback by username.
	// Reject ANY auth_source mismatch (including local accounts) to prevent account takeover (C-3).
	u, _, _, err := s.lookupUser(ctx, "auth_source = ? AND external_id = ?", source, extID)
	if err != nil {
		u, _, _, err = s.lookupUser(ctx, "username = ?", username)
		if err == nil && u.AuthSource != source {
			return LoginResult{}, errs.New(errs.KindConflict, "auth_source_mismatch", fmt.Sprintf("user %q belongs to auth source %q", username, u.AuthSource))
		}
	}

	now := s.clk.Now().UTC()
	nowNs := now.UnixNano()
	if err != nil {
		if !jit {
			_ = s.recordLoginAudit(ctx, "", username, ip, "", audit.OutcomeDenied, source+"_jit_disabled")
			return LoginResult{}, errs.New(errs.KindUnauthenticated, "user_not_provisioned", "user is not provisioned and JIT is disabled")
		}
		newID, idErr := s.idg.New()
		if idErr != nil {
			return LoginResult{}, idErr
		}
		if err := s.db.Submit(ctx, sqlite.Unit{
			Flow: "_auth",
			Prio: sqlite.PrioHigh,
			Fn: func(ctx context.Context, tx *sql.Tx) error {
				_, execErr := tx.ExecContext(ctx, `
					INSERT INTO users(
						id, username, principal_type, auth_source, external_id, password_hash,
						status, must_change_password, mfa_enabled, mfa_totp_last_step,
						failed_attempts, locked_until_ns, created_at_ns, updated_at_ns, last_login_ns
					) VALUES (?, ?, 'user', ?, ?, '', 'active', 0, 0, 0, 0, 0, ?, ?, ?)`,
					newID.String(), username, source, extID, nowNs, nowNs, nowNs)
				return execErr
			},
		}); err != nil {
			return LoginResult{}, err
		}
		u = User{
			ID:            newID.String(),
			Username:      username,
			PrincipalType: PrincipalTypeUser,
			AuthSource:    source,
			ExternalID:    extID,
			Status:        StatusActive,
			CreatedAt:     now,
			UpdatedAt:     now,
		}
	}

	if u.Status != StatusActive || u.PrincipalType == PrincipalTypeService {
		_ = s.recordLoginAudit(ctx, u.ID, u.Username, ip, "", audit.OutcomeDenied, source+"_disabled")
		return LoginResult{}, errs.New(errs.KindUnauthenticated, "user_disabled", "user account is disabled")
	}

	rolesToBind := uniqueStrings(id.Roles)
	if len(rolesToBind) == 0 {
		rolesToBind = uniqueStrings(defaultRoles)
	}
	if syncErr := s.syncExternalRoleBindings(ctx, u.ID, rolesToBind, source); syncErr != nil {
		return LoginResult{}, syncErr
	}

	if err := s.checkAppAccess(ctx, u.ID, app); err != nil {
		_ = s.recordLoginAudit(ctx, u.ID, u.Username, ip, "", audit.OutcomeDenied, "missing_gui_permission")
		return LoginResult{}, err
	}

	mfaSatisfied := id.MFASatisfied
	restricted := !mfaSatisfied && s.mfaRequiredForUser(ctx, u.ID)

	if err := s.finalizeLoginState(ctx, u.ID, 0, nowNs); err != nil {
		return LoginResult{}, err
	}
	sess, err := s.CreateSession(ctx, u.ID, app, source, mfaSatisfied, restricted, normalizeIP(ip), userAgent)
	if err != nil {
		return LoginResult{}, err
	}
	_ = s.recordLoginAudit(ctx, u.ID, u.Username, ip, "", audit.OutcomeSuccess, source)
	t := now
	u.LastLoginAt = &t
	return LoginResult{
		User:      u,
		Session:   &sess,
		CSRFToken: sess.CSRFToken,
	}, nil
}

func (s *Service) syncExternalRoleBindings(ctx context.Context, userID string, roleNames []string, source string) error {
	nowNs := s.clk.Now().UnixNano()
	syncActor := source + "_sync"
	desired := make(map[string]struct{}, len(roleNames))
	for _, r := range roleNames {
		desired[r] = struct{}{}
	}
	return s.db.Submit(ctx, sqlite.Unit{
		Flow: "_auth",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			// Revoke any previously synced bindings for this source that are no longer granted (even when roleNames is empty).
			rows, err := tx.QueryContext(ctx, `
				SELECT id, role_name FROM role_bindings
				WHERE principal_id = ? AND created_by = ?`,
				userID, syncActor)
			if err != nil {
				return err
			}
			var staleIDs []string
			for rows.Next() {
				var bid, rname string
				if err := rows.Scan(&bid, &rname); err != nil {
					_ = rows.Close()
					return err
				}
				if _, keep := desired[rname]; !keep {
					staleIDs = append(staleIDs, bid)
				}
			}
			if err := rows.Err(); err != nil {
				_ = rows.Close()
				return err
			}
			_ = rows.Close()
			for _, bid := range staleIDs {
				if _, err := tx.ExecContext(ctx, `DELETE FROM role_bindings WHERE id = ?`, bid); err != nil {
					return err
				}
			}

			for _, roleName := range roleNames {
				var existsRole int
				if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM roles WHERE name = ?`, roleName).Scan(&existsRole); err != nil || existsRole == 0 {
					continue
				}
				var hasBinding int
				if err := tx.QueryRowContext(ctx, `
					SELECT COUNT(*) FROM role_bindings
					WHERE principal_id = ? AND role_name = ? AND scope_kind = 'global' AND scope_value = ''`,
					userID, roleName).Scan(&hasBinding); err != nil {
					return err
				}
				if hasBinding > 0 {
					continue
				}
				bid, err := s.idg.New()
				if err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, `
					INSERT INTO role_bindings(id, principal_id, role_name, scope_kind, scope_value, created_at_ns, created_by)
					VALUES (?, ?, ?, 'global', '', ?, ?)`,
					bid.String(), userID, roleName, nowNs, syncActor); err != nil {
					return err
				}
			}
			return nil
		},
	})
}
