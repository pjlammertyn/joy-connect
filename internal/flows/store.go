// SPDX-License-Identifier: MPL-2.0

package flows

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/authz"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

// Store manages Flow definitions, revisions, UI layout updates, and scoped queries in SQLite.
type Store struct {
	db      *sqlite.Store
	clk     clock.Clock
	idg     *ids.Generator
	connVal ConnectorValidator
}

// NewStore creates a Flow Store backed by db.
func NewStore(db *sqlite.Store, clk clock.Clock, idg *ids.Generator, connVal ConnectorValidator) (*Store, error) {
	if db == nil {
		return nil, errs.New(errs.KindValidation, "nil_sqlite_store", "sqlite store must not be nil")
	}
	if clk == nil {
		clk = clock.Real()
	}
	if idg == nil {
		idg = ids.NewGenerator(clk, nil)
	}
	return &Store{db: db, clk: clk, idg: idg, connVal: connVal}, nil
}

// Create validates and persists a new Flow with revision 1 and ui_revision 1.
func (s *Store) Create(ctx context.Context, in CreateInput) (Flow, error) {
	if fe := ValidateFlow(in.Name, in.Definition, s.connVal); len(fe) > 0 {
		return Flow{}, errs.Validation("invalid flow definition", fe...)
	}

	def := normalizeDefinition(in.Definition)
	defBytes, err := json.Marshal(def)
	if err != nil {
		return Flow{}, errs.Wrap(errs.KindInternal, "marshal_flow_failed", "marshal flow definition", err)
	}
	defHash, err := CanonicalHash(def)
	if err != nil {
		return Flow{}, err
	}

	uiBytes := normalizeUIJSON(in.UI)
	tags := normalizeTags(in.Tags)
	tagsBytes, err := json.Marshal(tags)
	if err != nil {
		return Flow{}, err
	}

	flowID, err := s.idg.New()
	if err != nil {
		return Flow{}, errs.Wrap(errs.KindInternal, "flow_id_failed", "generate flow id", err)
	}

	now := s.clk.Now().UTC()
	nowNs := now.UnixNano()
	name := strings.TrimSpace(in.Name)

	err = s.db.Submit(ctx, sqlite.Unit{
		Flow: "_flows",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			var dup int
			if qErr := tx.QueryRowContext(ctx, `SELECT 1 FROM flows WHERE name = ?`, name).Scan(&dup); qErr == nil {
				return errs.New(errs.KindConflict, "flow_name_exists", fmt.Sprintf("flow %q already exists", name))
			}

			if _, err := tx.ExecContext(ctx, `
				INSERT INTO flows(
					id, name, description, enabled, group_name, tags_json,
					revision, ui_revision, definition_json, definition_hash, ui_json,
					created_at_ns, updated_at_ns
				) VALUES (?, ?, ?, ?, ?, ?, 1, 1, ?, ?, ?, ?, ?)
			`, flowID.String(), name, in.Description, boolToInt(in.Enabled), in.Group, string(tagsBytes),
				string(defBytes), defHash, string(uiBytes), nowNs, nowNs); err != nil {
				return errs.Wrap(errs.KindInternal, "flow_insert_failed", "insert flow", err)
			}

			_, err := tx.ExecContext(ctx, `
				INSERT INTO flow_revisions(flow_id, revision, definition_json, definition_hash, comment, created_by, created_at_ns)
				VALUES (?, 1, ?, ?, ?, ?, ?)
			`, flowID.String(), string(defBytes), defHash, in.Comment, in.ActorID, nowNs)
			return err
		},
	})
	if err != nil {
		return Flow{}, err
	}

	return Flow{
		ID:             flowID.String(),
		Name:           name,
		Description:    in.Description,
		Enabled:        in.Enabled,
		Group:          in.Group,
		Tags:           tags,
		Revision:       1,
		UIRevision:     1,
		Definition:     def,
		DefinitionHash: defHash,
		UI:             uiBytes,
		CreatedAt:      now,
		UpdatedAt:      now,
	}, nil
}

// Get fetches a Flow by ID.
func (s *Store) Get(ctx context.Context, id string) (Flow, error) {
	row := s.db.Reader().QueryRowContext(ctx, `
		SELECT id, name, description, enabled, group_name, tags_json,
		       revision, ui_revision, definition_json, definition_hash, ui_json,
		       created_at_ns, updated_at_ns
		FROM flows WHERE id = ?
	`, id)
	f, err := scanFlow(row)
	if err == sql.ErrNoRows {
		return Flow{}, errs.New(errs.KindNotFound, "flow_not_found", fmt.Sprintf("flow %q not found", id))
	}
	if err != nil {
		return Flow{}, errs.Wrap(errs.KindInternal, "flow_get_failed", "get flow", err)
	}
	return f, nil
}

// GetByName fetches a Flow by exact name.
func (s *Store) GetByName(ctx context.Context, name string) (Flow, error) {
	row := s.db.Reader().QueryRowContext(ctx, `
		SELECT id, name, description, enabled, group_name, tags_json,
		       revision, ui_revision, definition_json, definition_hash, ui_json,
		       created_at_ns, updated_at_ns
		FROM flows WHERE name = ?
	`, strings.TrimSpace(name))
	f, err := scanFlow(row)
	if err == sql.ErrNoRows {
		return Flow{}, errs.New(errs.KindNotFound, "flow_not_found", fmt.Sprintf("flow %q not found", name))
	}
	if err != nil {
		return Flow{}, errs.Wrap(errs.KindInternal, "flow_get_failed", "get flow by name", err)
	}
	return f, nil
}

// List returns flows matching filter and permitted by scopeFilter (never leaking out-of-scope flows).
func (s *Store) List(ctx context.Context, filter ListFilter, scope authz.FlowScopeFilter) ([]Flow, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `
		SELECT id, name, description, enabled, group_name, tags_json,
		       revision, ui_revision, definition_json, definition_hash, ui_json,
		       created_at_ns, updated_at_ns
		FROM flows ORDER BY name ASC
	`)
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "flow_list_failed", "list flows", err)
	}
	defer rows.Close()

	var out []Flow
	qLower := strings.ToLower(strings.TrimSpace(filter.Query))
	for rows.Next() {
		f, err := scanFlow(rows)
		if err != nil {
			return nil, errs.Wrap(errs.KindInternal, "flow_scan_failed", "scan flow", err)
		}
		if !scope.Allows(f.ID, f.Tags, f.Group) {
			continue
		}
		if filter.Group != "" && f.Group != filter.Group {
			continue
		}
		if filter.Tag != "" && !containsString(f.Tags, filter.Tag) {
			continue
		}
		if qLower != "" && !strings.Contains(strings.ToLower(f.Name), qLower) && !strings.Contains(strings.ToLower(f.Description), qLower) {
			continue
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// Update validates definition/evolution/optimistic revision and creates revision+1.
func (s *Store) Update(ctx context.Context, id string, expectedRev int, in UpdateInput) (Flow, error) {
	if fe := ValidateFlow(in.Name, in.Definition, s.connVal); len(fe) > 0 {
		return Flow{}, errs.Validation("invalid flow definition", fe...)
	}

	def := normalizeDefinition(in.Definition)
	defBytes, err := json.Marshal(def)
	if err != nil {
		return Flow{}, errs.Wrap(errs.KindInternal, "marshal_flow_failed", "marshal flow definition", err)
	}
	defHash, err := CanonicalHash(def)
	if err != nil {
		return Flow{}, err
	}
	tags := normalizeTags(in.Tags)
	tagsBytes, err := json.Marshal(tags)
	if err != nil {
		return Flow{}, err
	}

	now := s.clk.Now().UTC()
	nowNs := now.UnixNano()
	name := strings.TrimSpace(in.Name)
	var updated Flow

	err = s.db.Submit(ctx, sqlite.Unit{
		Flow: "_flows",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			cur, err := scanFlow(tx.QueryRowContext(ctx, `
				SELECT id, name, description, enabled, group_name, tags_json,
				       revision, ui_revision, definition_json, definition_hash, ui_json,
				       created_at_ns, updated_at_ns
				FROM flows WHERE id = ?
			`, id))
			if err == sql.ErrNoRows {
				return errs.New(errs.KindNotFound, "flow_not_found", fmt.Sprintf("flow %q not found", id))
			}
			if err != nil {
				return err
			}
			if cur.Revision != expectedRev {
				return errs.New(errs.KindPreconditionFailed, "revision_mismatch", fmt.Sprintf("flow revision mismatch: expected %d, actual %d", expectedRev, cur.Revision))
			}

			if fe := ValidateSchemaEvolution(cur.Definition.Storage.MetadataColumns, def.Storage.MetadataColumns); len(fe) > 0 {
				return errs.Validation("invalid metadata schema evolution", fe...)
			}

			var nameOwner string
			if qErr := tx.QueryRowContext(ctx, `SELECT id FROM flows WHERE name = ? AND id <> ?`, name, id).Scan(&nameOwner); qErr == nil {
				return errs.New(errs.KindConflict, "flow_name_exists", fmt.Sprintf("flow %q already exists", name))
			}

			uiBytes := cur.UI
			if len(in.UI) > 0 {
				uiBytes = normalizeUIJSON(in.UI)
			}
			metadataChanged := name != cur.Name ||
				in.Description != cur.Description ||
				in.Enabled != cur.Enabled ||
				in.Group != cur.Group ||
				!slices.Equal(tags, cur.Tags)
			defChanged := defHash != cur.DefinitionHash
			uiChanged := !bytes.Equal(uiBytes, cur.UI)

			if !defChanged && !metadataChanged {
				if !uiChanged {
					updated = cur
					return nil
				}
				nextUIRev := cur.UIRevision + 1
				if _, err := tx.ExecContext(ctx, `
					UPDATE flows SET ui_json = ?, ui_revision = ?, updated_at_ns = ? WHERE id = ?
				`, string(uiBytes), nextUIRev, nowNs, id); err != nil {
					return err
				}
				updated = cur
				updated.UIRevision = nextUIRev
				updated.UI = uiBytes
				updated.UpdatedAt = now
				return nil
			}
			nextRev := cur.Revision + 1

			if _, err := tx.ExecContext(ctx, `
				UPDATE flows SET
					name = ?, description = ?, enabled = ?, group_name = ?, tags_json = ?,
					revision = ?, definition_json = ?, definition_hash = ?, ui_json = ?, updated_at_ns = ?
				WHERE id = ?
			`, name, in.Description, boolToInt(in.Enabled), in.Group, string(tagsBytes),
				nextRev, string(defBytes), defHash, string(uiBytes), nowNs, id); err != nil {
				return err
			}

			if _, err := tx.ExecContext(ctx, `
				INSERT INTO flow_revisions(flow_id, revision, definition_json, definition_hash, comment, created_by, created_at_ns)
				VALUES (?, ?, ?, ?, ?, ?, ?)
			`, id, nextRev, string(defBytes), defHash, in.Comment, in.ActorID, nowNs); err != nil {
				return err
			}

			updated = cur
			updated.Name = name
			updated.Description = in.Description
			updated.Enabled = in.Enabled
			updated.Group = in.Group
			updated.Tags = tags
			updated.Revision = nextRev
			updated.Definition = def
			updated.DefinitionHash = defHash
			updated.UI = uiBytes
			updated.UpdatedAt = now
			return nil
		},
	})
	if err != nil {
		return Flow{}, err
	}
	return updated, nil
}

// UpdateUI updates ONLY the visual layout (ui_json) and bumps ui_revision without changing revision or definition_hash (gui.md §9).
func (s *Store) UpdateUI(ctx context.Context, id string, expectedUIRev int, uiJSON json.RawMessage) (Flow, error) {
	trimmed := bytes.TrimSpace(uiJSON)
	if len(trimmed) == 0 || !json.Valid(trimmed) {
		return Flow{}, errs.New(errs.KindBadRequest, "invalid_ui_json", "ui payload must be valid JSON")
	}
	now := s.clk.Now().UTC()
	nowNs := now.UnixNano()
	var updated Flow

	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: "_flows",
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			cur, err := scanFlow(tx.QueryRowContext(ctx, `
				SELECT id, name, description, enabled, group_name, tags_json,
				       revision, ui_revision, definition_json, definition_hash, ui_json,
				       created_at_ns, updated_at_ns
				FROM flows WHERE id = ?
			`, id))
			if err == sql.ErrNoRows {
				return errs.New(errs.KindNotFound, "flow_not_found", fmt.Sprintf("flow %q not found", id))
			}
			if err != nil {
				return err
			}
			if cur.UIRevision != expectedUIRev {
				return errs.New(errs.KindPreconditionFailed, "ui_revision_mismatch", fmt.Sprintf("ui_revision mismatch: expected %d, actual %d", expectedUIRev, cur.UIRevision))
			}

			nextUIRev := cur.UIRevision + 1
			if _, err := tx.ExecContext(ctx, `
				UPDATE flows SET ui_json = ?, ui_revision = ?, updated_at_ns = ? WHERE id = ?
			`, string(trimmed), nextUIRev, nowNs, id); err != nil {
				return err
			}

			updated = cur
			updated.UIRevision = nextUIRev
			updated.UI = trimmed
			updated.UpdatedAt = now
			return nil
		},
	})
	if err != nil {
		return Flow{}, err
	}
	return updated, nil
}

// Delete removes a flow when expectedRev matches current revision.
func (s *Store) Delete(ctx context.Context, id string, expectedRev int) error {
	return s.db.Submit(ctx, sqlite.Unit{
		Flow: "_flows",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			var curRev int
			err := tx.QueryRowContext(ctx, `SELECT revision FROM flows WHERE id = ?`, id).Scan(&curRev)
			if err == sql.ErrNoRows {
				return errs.New(errs.KindNotFound, "flow_not_found", fmt.Sprintf("flow %q not found", id))
			}
			if err != nil {
				return err
			}
			if curRev != expectedRev {
				return errs.New(errs.KindPreconditionFailed, "revision_mismatch", "flow revision conflict on delete")
			}
			if _, err = tx.ExecContext(ctx, `DELETE FROM flow_deployments WHERE flow_id = ?`, id); err != nil {
				return err
			}
			_, err = tx.ExecContext(ctx, `DELETE FROM flows WHERE id = ?`, id)
			return err
		},
	})
}

// MarkDeployed persists the flow's deployed revision and timestamp across engine restarts.
func (s *Store) MarkDeployed(ctx context.Context, flowID string, revision int, deployedAtNs int64) error {
	if deployedAtNs <= 0 {
		deployedAtNs = s.clk.Now().UTC().UnixNano()
	}
	return s.db.Submit(ctx, sqlite.Unit{
		Flow: "_flows",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `
				INSERT INTO flow_deployments(flow_id, revision, deployed_at_ns)
				VALUES (?, ?, ?)
				ON CONFLICT(flow_id) DO UPDATE SET
					revision = excluded.revision,
					deployed_at_ns = excluded.deployed_at_ns
			`, flowID, revision, deployedAtNs)
			if err != nil {
				return errs.Wrap(errs.KindInternal, "flow_deploy_persist_failed", "persist flow deployment", err)
			}
			return nil
		},
	})
}

// MarkUndeployed removes the persisted deployment row for flowID and reports whether one existed.
func (s *Store) MarkUndeployed(ctx context.Context, flowID string) (bool, error) {
	var existed bool
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: "_flows",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, `DELETE FROM flow_deployments WHERE flow_id = ?`, flowID)
			if err != nil {
				return errs.Wrap(errs.KindInternal, "flow_undeploy_persist_failed", "remove flow deployment", err)
			}
			if n, rErr := res.RowsAffected(); rErr == nil && n > 0 {
				existed = true
			}
			return nil
		},
	})
	return existed, err
}

// GetDeployment fetches the persisted deployment row for flowID, if present.
func (s *Store) GetDeployment(ctx context.Context, flowID string) (Deployment, bool, error) {
	var d Deployment
	err := s.db.Reader().QueryRowContext(ctx, `
		SELECT flow_id, revision, deployed_at_ns
		FROM flow_deployments WHERE flow_id = ?
	`, flowID).Scan(&d.FlowID, &d.Revision, &d.DeployedAtNs)
	if err == sql.ErrNoRows {
		return Deployment{}, false, nil
	}
	if err != nil {
		return Deployment{}, false, errs.Wrap(errs.KindInternal, "flow_deployment_get_failed", "get flow deployment", err)
	}
	return d, true, nil
}

// ListDeployments returns all persisted flow deployments ordered by deployment timestamp and flow ID.
func (s *Store) ListDeployments(ctx context.Context) ([]Deployment, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `
		SELECT flow_id, revision, deployed_at_ns
		FROM flow_deployments ORDER BY deployed_at_ns ASC, flow_id ASC
	`)
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "flow_deployments_list_failed", "list flow deployments", err)
	}
	defer rows.Close()

	var out []Deployment
	for rows.Next() {
		var d Deployment
		if err := rows.Scan(&d.FlowID, &d.Revision, &d.DeployedAtNs); err != nil {
			return nil, errs.Wrap(errs.KindInternal, "flow_deployment_scan_failed", "scan flow deployment", err)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// ListRevisions returns historical revisions for flowID ordered newest first.
func (s *Store) ListRevisions(ctx context.Context, flowID string) ([]Revision, error) {
	rows, err := s.db.Reader().QueryContext(ctx, `
		SELECT flow_id, revision, definition_json, definition_hash, comment, created_by, created_at_ns
		FROM flow_revisions WHERE flow_id = ? ORDER BY revision DESC
	`, flowID)
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "list_revisions_failed", "list flow revisions", err)
	}
	defer rows.Close()

	var out []Revision
	for rows.Next() {
		rev, err := scanRevision(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rev)
	}
	return out, rows.Err()
}

// GetRevision returns a specific revision of flowID.
func (s *Store) GetRevision(ctx context.Context, flowID string, revNum int) (Revision, error) {
	row := s.db.Reader().QueryRowContext(ctx, `
		SELECT flow_id, revision, definition_json, definition_hash, comment, created_by, created_at_ns
		FROM flow_revisions WHERE flow_id = ? AND revision = ?
	`, flowID, revNum)
	rev, err := scanRevision(row)
	if err == sql.ErrNoRows {
		return Revision{}, errs.New(errs.KindNotFound, "revision_not_found", fmt.Sprintf("flow %q revision %d not found", flowID, revNum))
	}
	if err != nil {
		return Revision{}, errs.Wrap(errs.KindInternal, "get_revision_failed", "get flow revision", err)
	}
	return rev, nil
}

// Rollback creates a new revision restoring targetRev's definition without rewriting history (api.md §5.3).
func (s *Store) Rollback(ctx context.Context, flowID string, targetRev, expectedRev int, comment, actorID string) (Flow, error) {
	cur, err := s.Get(ctx, flowID)
	if err != nil {
		return Flow{}, err
	}
	target, err := s.GetRevision(ctx, flowID, targetRev)
	if err != nil {
		return Flow{}, err
	}
	if strings.TrimSpace(comment) == "" {
		comment = fmt.Sprintf("Rollback to revision %d", targetRev)
	}
	return s.Update(ctx, flowID, expectedRev, UpdateInput{
		Name:        cur.Name,
		Description: cur.Description,
		Enabled:     cur.Enabled,
		Group:       cur.Group,
		Tags:        cur.Tags,
		Definition:  target.Definition,
		Comment:     comment,
		ActorID:     actorID,
	})
}

type scanner interface {
	Scan(dest ...any) error
}

func scanFlow(s scanner) (Flow, error) {
	var f Flow
	var enabledInt int
	var tagsJSON, defJSON, uiJSON string
	var crNs, upNs int64
	if err := s.Scan(
		&f.ID, &f.Name, &f.Description, &enabledInt, &f.Group, &tagsJSON,
		&f.Revision, &f.UIRevision, &defJSON, &f.DefinitionHash, &uiJSON,
		&crNs, &upNs,
	); err != nil {
		return Flow{}, err
	}
	f.Enabled = enabledInt != 0
	if tagsJSON != "" {
		_ = json.Unmarshal([]byte(tagsJSON), &f.Tags)
	}
	if err := json.Unmarshal([]byte(defJSON), &f.Definition); err != nil {
		return Flow{}, err
	}
	if uiJSON == "" {
		uiJSON = "{}"
	}
	f.UI = json.RawMessage(uiJSON)
	f.CreatedAt = time.Unix(0, crNs).UTC()
	f.UpdatedAt = time.Unix(0, upNs).UTC()
	return f, nil
}

func scanRevision(s scanner) (Revision, error) {
	var r Revision
	var defJSON string
	var crNs int64
	if err := s.Scan(&r.FlowID, &r.Revision, &defJSON, &r.DefinitionHash, &r.Comment, &r.CreatedBy, &crNs); err != nil {
		return Revision{}, err
	}
	if err := json.Unmarshal([]byte(defJSON), &r.Definition); err != nil {
		return Revision{}, err
	}
	r.CreatedAt = time.Unix(0, crNs).UTC()
	return r, nil
}

func normalizeDefinition(def Definition) Definition {
	if def.Storage.Preset == "" {
		def.Storage.Preset = PresetProduction
	}
	if def.Nodes == nil {
		def.Nodes = []Node{}
	}
	if def.Edges == nil {
		def.Edges = []Edge{}
	}
	return def
}

func normalizeUIJSON(raw json.RawMessage) json.RawMessage {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return json.RawMessage(`{}`)
	}
	return trimmed
}

func normalizeTags(tags []string) []string {
	if len(tags) == 0 {
		return []string{}
	}
	out := make([]string, 0, len(tags))
	seen := make(map[string]struct{}, len(tags))
	for _, t := range tags {
		s := strings.TrimSpace(t)
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func containsString(haystack []string, needle string) bool {
	for _, item := range haystack {
		if item == needle {
			return true
		}
	}
	return false
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
