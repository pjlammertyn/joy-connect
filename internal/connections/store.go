// SPDX-License-Identifier: MPL-2.0

package connections

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

// Prober performs a minimal safe connectivity probe for a profile.
type Prober interface {
	Probe(ctx context.Context, p Profile) (TestResult, error)
}

// ProbeFunc adapts a function to Prober.
type ProbeFunc func(ctx context.Context, p Profile) (TestResult, error)

// Probe invokes fn(ctx, p).
func (fn ProbeFunc) Probe(ctx context.Context, p Profile) (TestResult, error) { return fn(ctx, p) }

// Store manages connection_profiles and connection_grants in SQLite.
type Store struct {
	db  *sqlite.Store
	clk clock.Clock
	ids *ids.Generator
}

// NewStore constructs a connections Store backed by db.
func NewStore(db *sqlite.Store, clk clock.Clock, idGen *ids.Generator) (*Store, error) {
	if db == nil {
		return nil, errs.New(errs.KindValidation, "conn.nil_db", "sqlite store must not be nil")
	}
	if clk == nil {
		clk = clock.Real()
	}
	if idGen == nil {
		idGen = ids.NewGenerator(clk, nil)
	}
	return &Store{db: db, clk: clk, ids: idGen}, nil
}

// UpsertProfile creates or updates a connection profile, incrementing its revision on update.
func (s *Store) UpsertProfile(ctx context.Context, p Profile) (Profile, error) {
	if err := Validate(p); err != nil {
		return Profile{}, err
	}
	cfgBytes, err := json.Marshal(p.Config)
	if err != nil {
		return Profile{}, errs.Wrap(errs.KindValidation, "conn.marshal_config", "encode profile config", err)
	}
	nowNs := s.clk.Now().UTC().UnixNano()
	enabledInt := 0
	if p.Enabled {
		enabledInt = 1
	}

	var stored Profile
	err = s.db.Submit(ctx, sqlite.Unit{
		Flow: "_connections",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			var curRev int
			var createdNs int64
			qErr := tx.QueryRowContext(ctx,
				`SELECT revision, created_at_ns FROM connection_profiles WHERE name = ?`, p.Name,
			).Scan(&curRev, &createdNs)
			if errors.Is(qErr, sql.ErrNoRows) {
				stored = Profile{
					Name:        p.Name,
					Kind:        p.Kind,
					Description: p.Description,
					Enabled:     p.Enabled,
					Config:      p.Config,
					Revision:    1,
					CreatedAtNs: nowNs,
					UpdatedAtNs: nowNs,
					UpdatedBy:   p.UpdatedBy,
				}
				_, err := tx.ExecContext(ctx,
					`INSERT INTO connection_profiles(name, kind, config_json, revision, created_at_ns, updated_at_ns, description, enabled, updated_by)
					 VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?)`,
					p.Name, string(p.Kind), string(cfgBytes), nowNs, nowNs, p.Description, enabledInt, p.UpdatedBy,
				)
				return err
			}
			if qErr != nil {
				return qErr
			}
			nextRev := curRev + 1
			stored = Profile{
				Name:        p.Name,
				Kind:        p.Kind,
				Description: p.Description,
				Enabled:     p.Enabled,
				Config:      p.Config,
				Revision:    nextRev,
				CreatedAtNs: createdNs,
				UpdatedAtNs: nowNs,
				UpdatedBy:   p.UpdatedBy,
			}
			_, err := tx.ExecContext(ctx,
				`UPDATE connection_profiles
				    SET kind = ?, config_json = ?, revision = ?, updated_at_ns = ?, description = ?, enabled = ?, updated_by = ?
				  WHERE name = ?`,
				string(p.Kind), string(cfgBytes), nextRev, nowNs, p.Description, enabledInt, p.UpdatedBy, p.Name,
			)
			return err
		},
	})
	if err != nil {
		return Profile{}, errs.Wrap(errs.KindInternal, "conn.upsert_failed", "save connection profile", err)
	}
	return stored, nil
}

// GetProfile retrieves a named connection profile.
func (s *Store) GetProfile(ctx context.Context, name string) (Profile, error) {
	var (
		p       Profile
		kindStr string
		cfgJSON string
		enabled int
	)
	err := s.db.Reader().QueryRowContext(ctx,
		`SELECT name, kind, config_json, revision, created_at_ns, updated_at_ns, description, enabled, updated_by
		   FROM connection_profiles WHERE name = ?`, name,
	).Scan(&p.Name, &kindStr, &cfgJSON, &p.Revision, &p.CreatedAtNs, &p.UpdatedAtNs, &p.Description, &enabled, &p.UpdatedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return Profile{}, errs.New(errs.KindNotFound, "conn.not_found", fmt.Sprintf("connection profile %q not found", name))
	}
	if err != nil {
		return Profile{}, errs.Wrap(errs.KindInternal, "conn.get_failed", "load connection profile", err)
	}
	p.Kind = Kind(kindStr)
	p.Enabled = enabled != 0
	if err := json.Unmarshal([]byte(cfgJSON), &p.Config); err != nil {
		return Profile{}, errs.Wrap(errs.KindInternal, "conn.corrupt_config", "decode profile config JSON", err)
	}
	return p, nil
}

// ListProfiles returns all profiles ordered by name.
func (s *Store) ListProfiles(ctx context.Context) ([]Profile, error) {
	rows, err := s.db.Reader().QueryContext(ctx,
		`SELECT name, kind, config_json, revision, created_at_ns, updated_at_ns, description, enabled, updated_by
		   FROM connection_profiles ORDER BY name`,
	)
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "conn.list_failed", "list connection profiles", err)
	}
	defer func() { _ = rows.Close() }()

	var out []Profile
	for rows.Next() {
		var (
			p       Profile
			kindStr string
			cfgJSON string
			enabled int
		)
		if err := rows.Scan(&p.Name, &kindStr, &cfgJSON, &p.Revision, &p.CreatedAtNs, &p.UpdatedAtNs, &p.Description, &enabled, &p.UpdatedBy); err != nil {
			return nil, errs.Wrap(errs.KindInternal, "conn.scan_failed", "scan connection profile", err)
		}
		p.Kind = Kind(kindStr)
		p.Enabled = enabled != 0
		if err := json.Unmarshal([]byte(cfgJSON), &p.Config); err != nil {
			return nil, errs.Wrap(errs.KindInternal, "conn.corrupt_config", "decode profile config JSON", err)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// DeleteProfile removes a connection profile by name.
func (s *Store) DeleteProfile(ctx context.Context, name string) error {
	var affected int64
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: "_connections",
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, `DELETE FROM connection_profiles WHERE name = ?`, name)
			if err != nil {
				return err
			}
			affected, _ = res.RowsAffected()
			return nil
		},
	})
	if err != nil {
		return errs.Wrap(errs.KindInternal, "conn.delete_failed", "delete connection profile", err)
	}
	if affected == 0 {
		return errs.New(errs.KindNotFound, "conn.not_found", fmt.Sprintf("connection profile %q not found", name))
	}
	return nil
}

// UpsertGrant creates or updates a flow's requested grant (unapproved by default unless ApproveGrant is called).
func (s *Store) UpsertGrant(ctx context.Context, flowID, profileName string, capabilities []string) (Grant, error) {
	return s.UpsertGrantBy(ctx, flowID, profileName, capabilities, "")
}

// UpsertGrantBy creates or updates a flow's requested grant recording requestedBy for four-eyes enforcement.
func (s *Store) UpsertGrantBy(ctx context.Context, flowID, profileName string, capabilities []string, requestedBy string) (Grant, error) {
	if strings.TrimSpace(flowID) == "" || strings.TrimSpace(profileName) == "" {
		return Grant{}, errs.New(errs.KindValidation, "conn.invalid_grant", "flow_id and profile_name are required")
	}
	if len(capabilities) == 0 {
		return Grant{}, errs.New(errs.KindValidation, "conn.empty_capabilities", "at least one capability is required")
	}
	caps := slices.Clone(capabilities)
	slices.Sort(caps)
	caps = slices.Compact(caps)
	capsBytes, err := json.Marshal(caps)
	if err != nil {
		return Grant{}, err
	}
	newID, err := s.ids.New()
	if err != nil {
		return Grant{}, err
	}
	reqBy := strings.TrimSpace(requestedBy)
	nowNs := s.clk.Now().UTC().UnixNano()
	var out Grant

	err = s.db.Submit(ctx, sqlite.Unit{
		Flow: "_connections",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			var existingID string
			qErr := tx.QueryRowContext(ctx,
				`SELECT id FROM connection_grants WHERE flow_id = ? AND profile_name = ?`,
				flowID, profileName,
			).Scan(&existingID)
			if errors.Is(qErr, sql.ErrNoRows) {
				out = Grant{
					ID:           newID.String(),
					FlowID:       flowID,
					ProfileName:  profileName,
					Capabilities: caps,
					RequestedBy:  reqBy,
					CreatedAtNs:  nowNs,
				}
				_, err := tx.ExecContext(ctx,
					`INSERT INTO connection_grants(id, flow_id, profile_name, capabilities_json, requested_by, approved_by, created_at_ns)
					 VALUES (?, ?, ?, ?, ?, '', ?)`,
					out.ID, flowID, profileName, string(capsBytes), reqBy, nowNs,
				)
				return err
			}
			if qErr != nil {
				return qErr
			}
			out = Grant{
				ID:           existingID,
				FlowID:       flowID,
				ProfileName:  profileName,
				Capabilities: caps,
				RequestedBy:  reqBy,
				CreatedAtNs:  nowNs,
			}
			_, err := tx.ExecContext(ctx,
				`UPDATE connection_grants SET capabilities_json = ?, requested_by = ?, approved_by = '' WHERE id = ?`,
				string(capsBytes), reqBy, existingID,
			)
			return err
		},
	})
	if err != nil {
		return Grant{}, errs.Wrap(errs.KindInternal, "conn.grant_upsert_failed", "save connection grant", err)
	}
	return out, nil
}

// ApproveGrant marks an existing grant as approved by approver, enforcing four-eyes (approver != requested_by).
func (s *Store) ApproveGrant(ctx context.Context, grantID, approver string) (Grant, error) {
	approver = strings.TrimSpace(approver)
	if strings.TrimSpace(grantID) == "" || approver == "" {
		return Grant{}, errs.New(errs.KindValidation, "conn.invalid_approval", "grant id and approver are required")
	}
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: "_connections",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			var reqBy string
			qErr := tx.QueryRowContext(ctx,
				`SELECT requested_by FROM connection_grants WHERE id = ?`, grantID,
			).Scan(&reqBy)
			if errors.Is(qErr, sql.ErrNoRows) {
				return errs.New(errs.KindNotFound, "conn.grant_not_found", fmt.Sprintf("grant %q not found", grantID))
			}
			if qErr != nil {
				return qErr
			}
			if rb := strings.TrimSpace(reqBy); rb != "" && strings.EqualFold(rb, approver) {
				return errs.New(errs.KindForbidden, "conn.self_approval_forbidden", "requester cannot approve their own connection grant")
			}
			res, err := tx.ExecContext(ctx,
				`UPDATE connection_grants SET approved_by = ? WHERE id = ?`, approver, grantID,
			)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return errs.New(errs.KindNotFound, "conn.grant_not_found", fmt.Sprintf("grant %q not found", grantID))
			}
			return nil
		},
	})
	if err != nil {
		if errs.HasKind(err, errs.KindNotFound) || errs.HasKind(err, errs.KindForbidden) || errs.HasKind(err, errs.KindValidation) {
			return Grant{}, err
		}
		return Grant{}, errs.Wrap(errs.KindInternal, "conn.grant_approve_failed", "approve connection grant", err)
	}
	return s.GetGrant(ctx, grantID)
}

// GetGrant fetches a grant by ID.
func (s *Store) GetGrant(ctx context.Context, grantID string) (Grant, error) {
	var (
		g        Grant
		capsJSON string
	)
	err := s.db.Reader().QueryRowContext(ctx,
		`SELECT id, flow_id, profile_name, capabilities_json, requested_by, approved_by, created_at_ns
		   FROM connection_grants WHERE id = ?`, grantID,
	).Scan(&g.ID, &g.FlowID, &g.ProfileName, &capsJSON, &g.RequestedBy, &g.ApprovedBy, &g.CreatedAtNs)
	if errors.Is(err, sql.ErrNoRows) {
		return Grant{}, errs.New(errs.KindNotFound, "conn.grant_not_found", fmt.Sprintf("grant %q not found", grantID))
	}
	if err != nil {
		return Grant{}, errs.Wrap(errs.KindInternal, "conn.grant_get_failed", "load connection grant", err)
	}
	if err := json.Unmarshal([]byte(capsJSON), &g.Capabilities); err != nil {
		return Grant{}, errs.Wrap(errs.KindInternal, "conn.corrupt_grant", "decode capabilities", err)
	}
	return g, nil
}

// ListGrants lists grants, optionally filtered by flowID or profileName.
func (s *Store) ListGrants(ctx context.Context, flowID, profileName string) ([]Grant, error) {
	query := `SELECT id, flow_id, profile_name, capabilities_json, requested_by, approved_by, created_at_ns FROM connection_grants WHERE 1=1`
	var args []any
	if flowID != "" {
		query += ` AND flow_id = ?`
		args = append(args, flowID)
	}
	if profileName != "" {
		query += ` AND profile_name = ?`
		args = append(args, profileName)
	}
	query += ` ORDER BY flow_id, profile_name`

	rows, err := s.db.Reader().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "conn.grant_list_failed", "list grants", err)
	}
	defer func() { _ = rows.Close() }()

	var out []Grant
	for rows.Next() {
		var (
			g        Grant
			capsJSON string
		)
		if err := rows.Scan(&g.ID, &g.FlowID, &g.ProfileName, &capsJSON, &g.RequestedBy, &g.ApprovedBy, &g.CreatedAtNs); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(capsJSON), &g.Capabilities); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// DeleteGrant deletes a grant by ID.
func (s *Store) DeleteGrant(ctx context.Context, grantID string) error {
	var affected int64
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: "_connections",
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, `DELETE FROM connection_grants WHERE id = ?`, grantID)
			if err != nil {
				return err
			}
			affected, _ = res.RowsAffected()
			return nil
		},
	})
	if err != nil {
		return errs.Wrap(errs.KindInternal, "conn.grant_delete_failed", "delete grant", err)
	}
	if affected == 0 {
		return errs.New(errs.KindNotFound, "conn.grant_not_found", fmt.Sprintf("grant %q not found", grantID))
	}
	return nil
}

// Authorize fails closed unless the profile exists & is enabled, an approved grant covers capability,
// and for DB write capability the profile explicitly has read_only=false.
func (s *Store) Authorize(ctx context.Context, flowID, profileName, capability string) (Profile, error) {
	prof, err := s.GetProfile(ctx, profileName)
	if err != nil {
		return Profile{}, err
	}
	if !prof.Enabled {
		return Profile{}, errs.New(errs.KindForbidden, "conn.profile_disabled", fmt.Sprintf("connection profile %q is disabled", profileName))
	}
	if prof.Kind == KindDB && capability == "write" && prof.ReadOnlyDB() {
		return Profile{}, errs.New(errs.KindForbidden, "conn.profile_read_only", fmt.Sprintf("db profile %q is read_only", profileName))
	}

	var (
		capsJSON   string
		approvedBy string
	)
	err = s.db.Reader().QueryRowContext(ctx,
		`SELECT capabilities_json, approved_by FROM connection_grants WHERE flow_id = ? AND profile_name = ?`,
		flowID, profileName,
	).Scan(&capsJSON, &approvedBy)
	if errors.Is(err, sql.ErrNoRows) {
		return Profile{}, errs.New(errs.KindForbidden, "conn.grant_missing", fmt.Sprintf("flow %q lacks grant for profile %q", flowID, profileName))
	}
	if err != nil {
		return Profile{}, errs.Wrap(errs.KindInternal, "conn.grant_check_failed", "query grant", err)
	}
	if strings.TrimSpace(approvedBy) == "" {
		return Profile{}, errs.New(errs.KindGrantPending, "conn.grant_pending", fmt.Sprintf("grant for flow %q -> %q pending admin approval", flowID, profileName))
	}
	var caps []string
	if err := json.Unmarshal([]byte(capsJSON), &caps); err != nil {
		return Profile{}, errs.Wrap(errs.KindInternal, "conn.corrupt_grant", "decode capabilities", err)
	}
	if !slices.Contains(caps, capability) {
		return Profile{}, errs.New(errs.KindForbidden, "conn.capability_denied",
			fmt.Sprintf("grant for flow %q -> %q does not allow %q", flowID, profileName, capability))
	}
	return prof, nil
}

// TestProfile loads the profile and executes prober (or performs a static config sanity check if prober is nil).
func (s *Store) TestProfile(ctx context.Context, name string, prober Prober) (TestResult, error) {
	prof, err := s.GetProfile(ctx, name)
	if err != nil {
		return TestResult{}, err
	}
	if !prof.Enabled {
		return TestResult{Profile: prof.Name, Kind: prof.Kind, OK: false, Message: "profile disabled"}, nil
	}
	start := s.clk.Now()
	if prober == nil {
		return TestResult{
			Profile:   prof.Name,
			Kind:      prof.Kind,
			OK:        true,
			LatencyMs: s.clk.Since(start).Milliseconds(),
			Message:   "configuration validated",
		}, nil
	}
	res, err := prober.Probe(ctx, prof)
	if err != nil {
		return TestResult{
			Profile:   prof.Name,
			Kind:      prof.Kind,
			OK:        false,
			LatencyMs: s.clk.Since(start).Milliseconds(),
			Message:   err.Error(),
		}, err
	}
	res.Profile = prof.Name
	res.Kind = prof.Kind
	if res.LatencyMs == 0 {
		res.LatencyMs = s.clk.Since(start).Milliseconds()
	}
	return res, nil
}
