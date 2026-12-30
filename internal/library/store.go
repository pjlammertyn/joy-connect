// SPDX-License-Identifier: MPL-2.0

package library

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

const maxImportLibFileBytes = 4 << 20 // 4 MiB

func escapeLikePattern(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return r.Replace(s)
}

var validLibNameRe = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$`)

// LibraryVersion represents a stored draft or published library module/snippet/template.
type LibraryVersion struct {
	ID          string `json:"id"`
	LibraryID   string `json:"library_id"`
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Language    string `json:"language"`
	Version     string `json:"version"`
	Code        string `json:"code"`
	TestCode    string `json:"test_code,omitempty"`
	Doc         string `json:"doc,omitempty"`
	Published   bool   `json:"published"`
	SHA256      string `json:"sha256"`
	CreatedAtNs int64  `json:"created_at_ns"`
	CreatedBy   string `json:"created_by,omitempty"`
	ReadOnly    bool   `json:"read_only,omitempty"`
}

// WhereUsedRef identifies a flow or library referencing a given library name.
type WhereUsedRef struct {
	Kind string `json:"kind"` // "flow" | "library"
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Manifest models library.yaml for GitOps directory import/export.
type Manifest struct {
	Name        string `yaml:"name"`
	Version     string `yaml:"version"`
	Kind        string `yaml:"kind"`
	Language    string `yaml:"language,omitempty"`
	Description string `yaml:"description,omitempty"`
}

// NormalizeLanguage validates and normalizes a library language identifier to "lua" or "js".
func NormalizeLanguage(lang string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(lang)) {
	case "", "lua":
		return "lua", nil
	case "js", "javascript":
		return "js", nil
	default:
		return "", errs.New(errs.KindValidation, "lib.invalid_language",
			fmt.Sprintf("invalid library language %q (want lua or js)", lang))
	}
}

// StoreOptions configures a library Store.
type StoreOptions struct {
	DB            *sqlite.Store
	Clock         clock.Clock
	IDs           *ids.Generator
	RequireReview bool
}

// Store persists library drafts and immutable published versions in SQLite alongside built-in std.* packs.
type Store struct {
	db            *sqlite.Store
	clk           clock.Clock
	ids           *ids.Generator
	requireReview bool
}

// NewStore creates a library Store.
func NewStore(opts StoreOptions) (*Store, error) {
	if opts.DB == nil {
		return nil, errs.New(errs.KindValidation, "lib.nil_db", "sqlite store must not be nil")
	}
	clk := opts.Clock
	if clk == nil {
		clk = clock.Real()
	}
	idGen := opts.IDs
	if idGen == nil {
		idGen = ids.NewGenerator(clk, nil)
	}
	return &Store{db: opts.DB, clk: clk, ids: idGen, requireReview: opts.RequireReview}, nil
}

// ValidateName checks namespace syntax and rejects reserved names when writable=true.
func ValidateName(name string, writable bool) error {
	if !validLibNameRe.MatchString(name) {
		return errs.New(errs.KindValidation, "lib.invalid_name", fmt.Sprintf("invalid library name %q", name))
	}
	if writable && strings.HasPrefix(name, "std.") {
		return errs.New(errs.KindForbidden, "lib.reserved_std", "std.* libraries are built-in and read-only")
	}
	return nil
}

// SaveDraft creates or updates an unpublished draft version of a library.
func (s *Store) SaveDraft(ctx context.Context, lv LibraryVersion) (LibraryVersion, error) {
	if err := ValidateName(lv.Name, true); err != nil {
		return LibraryVersion{}, err
	}
	if strings.TrimSpace(lv.Version) == "" {
		return LibraryVersion{}, errs.New(errs.KindValidation, "lib.empty_version", "library version is required")
	}
	if strings.TrimSpace(lv.Code) == "" {
		return LibraryVersion{}, errs.New(errs.KindValidation, "lib.empty_code", "library code is required")
	}
	kind := strings.TrimSpace(lv.Kind)
	if kind == "" {
		kind = "module"
	}
	lang, err := NormalizeLanguage(lv.Language)
	if err != nil {
		return LibraryVersion{}, err
	}
	if lv.LibraryID == "" {
		lv.LibraryID = lv.Name
	}
	sum := sha256.Sum256([]byte(lv.Code))
	hexHash := hex.EncodeToString(sum[:])
	nowNs := s.clk.Now().UTC().UnixNano()
	newID, err := s.ids.New()
	if err != nil {
		return LibraryVersion{}, err
	}

	var stored LibraryVersion
	err = s.db.Submit(ctx, sqlite.Unit{
		Flow: "_library",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			var existingID string
			var published int
			qErr := tx.QueryRowContext(ctx,
				`SELECT id, published FROM library_versions WHERE name = ? AND version = ?`,
				lv.Name, lv.Version,
			).Scan(&existingID, &published)
			if errors.Is(qErr, sql.ErrNoRows) {
				stored = LibraryVersion{
					ID:          newID.String(),
					LibraryID:   lv.LibraryID,
					Name:        lv.Name,
					Kind:        kind,
					Language:    lang,
					Version:     lv.Version,
					Code:        lv.Code,
					TestCode:    lv.TestCode,
					Doc:         lv.Doc,
					Published:   false,
					SHA256:      hexHash,
					CreatedAtNs: nowNs,
					CreatedBy:   lv.CreatedBy,
				}
				_, err := tx.ExecContext(ctx,
					`INSERT INTO library_versions(id, library_id, name, kind, language, version, code, test_code, doc, published, sha256, created_at_ns, created_by)
					 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)`,
					stored.ID, stored.LibraryID, stored.Name, stored.Kind, stored.Language, stored.Version,
					stored.Code, stored.TestCode, stored.Doc, stored.SHA256, stored.CreatedAtNs, stored.CreatedBy,
				)
				return err
			}
			if qErr != nil {
				return qErr
			}
			if published != 0 {
				return errs.New(errs.KindConflict, "lib.immutable_published",
					fmt.Sprintf("published library %s@%s cannot be overwritten", lv.Name, lv.Version))
			}
			stored = LibraryVersion{
				ID:          existingID,
				LibraryID:   lv.LibraryID,
				Name:        lv.Name,
				Kind:        kind,
				Language:    lang,
				Version:     lv.Version,
				Code:        lv.Code,
				TestCode:    lv.TestCode,
				Doc:         lv.Doc,
				Published:   false,
				SHA256:      hexHash,
				CreatedAtNs: nowNs,
				CreatedBy:   lv.CreatedBy,
			}
			_, err := tx.ExecContext(ctx,
				`UPDATE library_versions
				    SET kind = ?, language = ?, code = ?, test_code = ?, doc = ?, sha256 = ?, created_at_ns = ?, created_by = ?
				  WHERE id = ?`,
				stored.Kind, stored.Language, stored.Code, stored.TestCode, stored.Doc, stored.SHA256, stored.CreatedAtNs, stored.CreatedBy, existingID,
			)
			return err
		},
	})
	if err != nil {
		if errs.HasKind(err, errs.KindConflict) {
			return LibraryVersion{}, err
		}
		return LibraryVersion{}, errs.Wrap(errs.KindInternal, "lib.save_failed", "save library draft", err)
	}
	return stored, nil
}

// Publish transitions a draft library version to immutable published state.
func (s *Store) Publish(ctx context.Context, name, version, approver string) (LibraryVersion, error) {
	if err := ValidateName(name, true); err != nil {
		return LibraryVersion{}, err
	}
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: "_library",
		Prio: sqlite.PrioHigh,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			var (
				id        string
				published int
				createdBy string
			)
			qErr := tx.QueryRowContext(ctx,
				`SELECT id, published, created_by FROM library_versions WHERE name = ? AND version = ?`,
				name, version,
			).Scan(&id, &published, &createdBy)
			if errors.Is(qErr, sql.ErrNoRows) {
				return errs.New(errs.KindNotFound, "lib.not_found", fmt.Sprintf("library %s@%s not found", name, version))
			}
			if qErr != nil {
				return qErr
			}
			if s.requireReview {
				if strings.TrimSpace(approver) == "" || approver == createdBy {
					return errs.New(errs.KindForbidden, "lib.review_required", "publishing requires approval by a different user")
				}
			}
			if published != 0 {
				return nil
			}
			_, err := tx.ExecContext(ctx, `UPDATE library_versions SET published = 1 WHERE id = ?`, id)
			return err
		},
	})
	if err != nil {
		if errs.HasKind(err, errs.KindNotFound) || errs.HasKind(err, errs.KindForbidden) {
			return LibraryVersion{}, err
		}
		return LibraryVersion{}, errs.Wrap(errs.KindInternal, "lib.publish_failed", "publish library version", err)
	}
	return s.Get(ctx, name, version)
}

// Get retrieves a library version (checking embedded std.* first; empty version selects latest).
func (s *Store) Get(ctx context.Context, name, version string) (LibraryVersion, error) {
	if p, ok := FindStdPack(name); ok {
		return packToVersion(p), nil
	}
	query := `SELECT id, library_id, name, kind, language, version, code, test_code, doc, published, sha256, created_at_ns, created_by
	            FROM library_versions WHERE name = ?`
	args := []any{name}
	if version != "" {
		query += ` AND version = ?`
		args = append(args, version)
	} else {
		query += ` ORDER BY published DESC, created_at_ns DESC LIMIT 1`
	}
	var (
		out LibraryVersion
		pub int
	)
	err := s.db.Reader().QueryRowContext(ctx, query, args...).Scan(
		&out.ID, &out.LibraryID, &out.Name, &out.Kind, &out.Language, &out.Version,
		&out.Code, &out.TestCode, &out.Doc, &pub, &out.SHA256, &out.CreatedAtNs, &out.CreatedBy,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return LibraryVersion{}, errs.New(errs.KindNotFound, "lib.not_found", fmt.Sprintf("library %s@%s not found", name, version))
	}
	if err != nil {
		return LibraryVersion{}, errs.Wrap(errs.KindInternal, "lib.get_failed", "load library version", err)
	}
	if out.Language == "" {
		out.Language = "lua"
	}
	out.Published = pub != 0
	return out, nil
}

// GetPublished fetches an immutable published version (or embedded std.* pack).
func (s *Store) GetPublished(ctx context.Context, name, version string) (LibraryVersion, error) {
	lv, err := s.Get(ctx, name, version)
	if err != nil {
		return LibraryVersion{}, err
	}
	if !lv.Published {
		return LibraryVersion{}, errs.New(errs.KindValidation, "lib.not_published", fmt.Sprintf("library %s@%s is still a draft", name, lv.Version))
	}
	return lv, nil
}

// List returns matching libraries, optionally including unpublished drafts.
func (s *Store) List(ctx context.Context, prefix string, includeDrafts bool) ([]LibraryVersion, error) {
	var out []LibraryVersion
	for _, p := range StdPacks() {
		if prefix == "" || strings.HasPrefix(p.Name, prefix) {
			out = append(out, packToVersion(p))
		}
	}

	query := `SELECT id, library_id, name, kind, language, version, code, test_code, doc, published, sha256, created_at_ns, created_by
	            FROM library_versions WHERE 1=1`
	var args []any
	if prefix != "" {
		query += ` AND name LIKE ? ESCAPE '\'`
		args = append(args, escapeLikePattern(prefix)+"%")
	}
	if !includeDrafts {
		query += ` AND published = 1`
	}
	query += ` ORDER BY name, created_at_ns DESC`

	rows, err := s.db.Reader().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "lib.list_failed", "list library versions", err)
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var (
			lv  LibraryVersion
			pub int
		)
		if err := rows.Scan(
			&lv.ID, &lv.LibraryID, &lv.Name, &lv.Kind, &lv.Language, &lv.Version,
			&lv.Code, &lv.TestCode, &lv.Doc, &pub, &lv.SHA256, &lv.CreatedAtNs, &lv.CreatedBy,
		); err != nil {
			return nil, err
		}
		if lv.Language == "" {
			lv.Language = "lua"
		}
		lv.Published = pub != 0
		out = append(out, lv)
	}
	return out, rows.Err()
}

// Delete removes a user library version from SQLite (forbids deleting std.*).
func (s *Store) Delete(ctx context.Context, name, version string) error {
	if err := ValidateName(name, true); err != nil {
		return err
	}
	var affected int64
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: "_library",
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, `DELETE FROM library_versions WHERE name = ? AND version = ?`, name, version)
			if err != nil {
				return err
			}
			affected, _ = res.RowsAffected()
			return nil
		},
	})
	if err != nil {
		return errs.Wrap(errs.KindInternal, "lib.delete_failed", "delete library version", err)
	}
	if affected == 0 {
		return errs.New(errs.KindNotFound, "lib.not_found", fmt.Sprintf("library %s@%s not found", name, version))
	}
	return nil
}

// DeleteAll removes all stored versions of a user library from SQLite (forbids deleting std.*).
func (s *Store) DeleteAll(ctx context.Context, name string) error {
	if err := ValidateName(name, true); err != nil {
		return err
	}
	var affected int64
	err := s.db.Submit(ctx, sqlite.Unit{
		Flow: "_library",
		Prio: sqlite.PrioNormal,
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			res, err := tx.ExecContext(ctx, `DELETE FROM library_versions WHERE name = ?`, name)
			if err != nil {
				return err
			}
			affected, _ = res.RowsAffected()
			return nil
		},
	})
	if err != nil {
		return errs.Wrap(errs.KindInternal, "lib.delete_failed", "delete library", err)
	}
	if affected == 0 {
		return errs.New(errs.KindNotFound, "lib.not_found", fmt.Sprintf("library %s not found", name))
	}
	return nil
}

// WhereUsed locates flows and peer libraries referencing name.
func (s *Store) WhereUsed(ctx context.Context, name string) ([]WhereUsedRef, error) {
	if strings.TrimSpace(name) == "" {
		return nil, errs.New(errs.KindValidation, "lib.empty_name", "library name is required")
	}
	var refs []WhereUsedRef

	likeName := "%" + escapeLikePattern(name) + "%"
	flowRows, err := s.db.Reader().QueryContext(ctx,
		`SELECT f.id, f.name
		   FROM flows f
		   JOIN flow_revisions r ON r.flow_id = f.id
		  WHERE r.definition_json LIKE ? ESCAPE '\'
		  GROUP BY f.id, f.name`, likeName,
	)
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "lib.where_used_flows", "query flows using library", err)
	}
	for flowRows.Next() {
		var id, fname string
		if err := flowRows.Scan(&id, &fname); err == nil {
			refs = append(refs, WhereUsedRef{Kind: "flow", ID: id, Name: fname})
		}
	}
	_ = flowRows.Close()

	libRows, err := s.db.Reader().QueryContext(ctx,
		`SELECT DISTINCT name, version FROM library_versions WHERE name != ? AND code LIKE ? ESCAPE '\'`,
		name, likeName,
	)
	if err != nil {
		return nil, errs.Wrap(errs.KindInternal, "lib.where_used_libs", "query libraries using library", err)
	}
	for libRows.Next() {
		var lname, ver string
		if err := libRows.Scan(&lname, &ver); err == nil {
			refs = append(refs, WhereUsedRef{Kind: "library", ID: lname + "@" + ver, Name: lname})
		}
	}
	_ = libRows.Close()
	return refs, nil
}

// ExportDir writes all user library versions to disk in GitOps layout (<dir>/<name>/library.yaml, modules/, tests/).
func (s *Store) ExportDir(ctx context.Context, dir string) (int, error) {
	items, err := s.List(ctx, "", true)
	if err != nil {
		return 0, err
	}
	exported := 0
	for _, lv := range items {
		if lv.ReadOnly {
			continue
		}
		libDir := filepath.Join(dir, lv.Name)
		if err := os.MkdirAll(filepath.Join(libDir, "modules"), 0o700); err != nil {
			return exported, err
		}
		lang, lErr := NormalizeLanguage(lv.Language)
		if lErr != nil {
			lang = "lua"
		}
		ext := "lua"
		if lang == "js" {
			ext = "js"
		}
		manBytes, err := yaml.Marshal(Manifest{
			Name:        lv.Name,
			Version:     lv.Version,
			Kind:        lv.Kind,
			Language:    lang,
			Description: lv.Doc,
		})
		if err != nil {
			return exported, err
		}
		if err := os.WriteFile(filepath.Join(libDir, "library.yaml"), manBytes, 0o600); err != nil {
			return exported, err
		}
		if err := os.WriteFile(filepath.Join(libDir, "modules", "init."+ext), []byte(lv.Code), 0o600); err != nil {
			return exported, err
		}
		if lv.TestCode != "" {
			if err := os.MkdirAll(filepath.Join(libDir, "tests"), 0o700); err != nil {
				return exported, err
			}
			if err := os.WriteFile(filepath.Join(libDir, "tests", "lib_test."+ext), []byte(lv.TestCode), 0o600); err != nil {
				return exported, err
			}
		}
		exported++
	}
	return exported, nil
}

// ImportDir imports GitOps library folders from dir as drafts (or no-ops when unchanged).
func (s *Store) ImportDir(ctx context.Context, dir, author string) (int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, errs.Wrap(errs.KindInternal, "lib.import_readdir", "read libraries directory", err)
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return 0, errs.Wrap(errs.KindInternal, "lib.import_abs", "resolve libraries directory", err)
	}
	root, err := os.OpenRoot(absDir)
	if err != nil {
		return 0, errs.Wrap(errs.KindInternal, "lib.import_root", "open libraries directory root", err)
	}
	defer func() { _ = root.Close() }()

	readLimited := func(rel string) ([]byte, error) {
		f, err := root.Open(rel)
		if err != nil {
			return nil, err
		}
		defer func() { _ = f.Close() }()
		b, err := io.ReadAll(io.LimitReader(f, maxImportLibFileBytes+1))
		if err != nil {
			return nil, err
		}
		if int64(len(b)) > maxImportLibFileBytes {
			return nil, fmt.Errorf("file %q exceeds %d bytes limit", rel, maxImportLibFileBytes)
		}
		return b, nil
	}

	imported := 0
	for _, ent := range entries {
		if !ent.IsDir() || strings.ContainsAny(ent.Name(), `/\`) || ent.Name() == ".." || ent.Name() == "." {
			continue
		}
		name := ent.Name()
		manRaw, err := readLimited(filepath.Join(name, "library.yaml"))
		if err != nil {
			continue
		}
		var man Manifest
		if err := yaml.Unmarshal(manRaw, &man); err != nil {
			return imported, errs.Wrap(errs.KindValidation, "lib.invalid_manifest", "parse library.yaml", err)
		}
		lang, lErr := NormalizeLanguage(man.Language)
		if lErr != nil {
			return imported, lErr
		}
		ext := "lua"
		if lang == "js" {
			ext = "js"
		}
		codePath := filepath.Join(name, "modules", "init."+ext)
		codeRaw, err := readLimited(codePath)
		if err != nil {
			return imported, errs.Wrap(errs.KindValidation, "lib.missing_module", "read modules/init."+ext, err)
		}
		testRaw, _ := readLimited(filepath.Join(name, "tests", "lib_test."+ext))
		if _, err := s.SaveDraft(ctx, LibraryVersion{
			Name:      man.Name,
			Kind:      man.Kind,
			Language:  lang,
			Version:   man.Version,
			Code:      string(codeRaw),
			TestCode:  string(testRaw),
			Doc:       man.Description,
			CreatedBy: author,
		}); err != nil {
			return imported, err
		}
		imported++
	}
	return imported, nil
}

func packToVersion(p StdPack) LibraryVersion {
	return LibraryVersion{
		ID:        "std:" + p.Name,
		LibraryID: p.Name,
		Name:      p.Name,
		Kind:      "module",
		Language:  "lua",
		Version:   p.Version,
		Code:      p.Code,
		TestCode:  p.TestCode,
		Doc:       p.Doc,
		Published: true,
		SHA256:    p.SHA256,
		CreatedBy: "joy-connect",
		ReadOnly:  true,
	}
}
