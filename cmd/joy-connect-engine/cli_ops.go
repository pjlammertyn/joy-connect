// SPDX-License-Identifier: MPL-2.0

package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	demoflows "github.com/pjlammertyn/joy-connect/examples/flows"
	"github.com/pjlammertyn/joy-connect/internal/audit"
	"github.com/pjlammertyn/joy-connect/internal/authz"
	"github.com/pjlammertyn/joy-connect/internal/config"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/flows/mirthimport"
	"github.com/pjlammertyn/joy-connect/internal/ids"
	"github.com/pjlammertyn/joy-connect/internal/msglog"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
	"github.com/pjlammertyn/joy-connect/internal/version"
)

const backupEncMagic = "JCBK01"

// prepareConfinedDataDir enforces data_dir permissions/ACLs and initializes confined <data_dir>/tmp (SPEC §11.4).
func prepareConfinedDataDir(dataDir string) error {
	if strings.TrimSpace(dataDir) == "" {
		return errs.New(errs.KindValidation, "empty_data_dir", "storage.data_dir must not be empty")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return errs.Wrap(errs.KindInternal, "mkdir_data_dir", "create storage.data_dir", err)
	}
	if err := checkFilePermissions(dataDir, true); err != nil {
		return err
	}
	tmpDir := filepath.Join(dataDir, "tmp")
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		return errs.Wrap(errs.KindInternal, "mkdir_data_tmp", "create confined data_dir/tmp", err)
	}
	entries, err := os.ReadDir(tmpDir)
	if err == nil {
		for _, e := range entries {
			_ = os.RemoveAll(filepath.Join(tmpDir, e.Name()))
		}
	}
	return nil
}

// --- GitOps flow CLI (SPEC §2.4, §12.2) ---

func runFlow(args []string, stdout, stderr io.Writer, opts runOptions) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: joy-connect-engine flow <import|import-mirth|install-demos|export|list> [flags]")
		return 2
	}
	switch args[0] {
	case "import":
		return runFlowImport(args[1:], stdout, stderr, opts)
	case "import-mirth":
		return runFlowImportMirth(args[1:], stdout, stderr)
	case "install-demos":
		return runFlowInstallDemos(args[1:], stdout, stderr, opts)
	case "export":
		return runFlowExport(args[1:], stdout, stderr, opts)
	case "list":
		return runFlowList(args[1:], stdout, stderr, opts)
	default:
		fmt.Fprintf(stderr, "unknown flow subcommand %q\n", args[0])
		return 2
	}
}

func runFlowImportMirth(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("flow import-mirth", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inPath := fs.String("in", "", "path to Mirth Connect channel XML export")
	outDir := fs.String("out-dir", "", "destination directory for converted YAML, scripts, and migration-report.json")
	lang := fs.String("lang", "js", "target script language (js | lua)")
	extract := fs.Bool("extract-scripts", true, "write scripts to file://scripts/* files")
	asJSON := fs.Bool("json", false, "output conversion result summary as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*inPath) == "" {
		fmt.Fprintln(stderr, "--in Mirth channel XML path is required")
		return 2
	}
	raw, err := os.ReadFile(*inPath)
	if err != nil {
		fmt.Fprintf(stderr, "read mirth xml: %v\n", err)
		return 1
	}
	res, err := mirthimport.Convert(raw, mirthimport.ConvertOptions{
		TargetLanguage: *lang,
		ExtractScripts: *extract,
	})
	if err != nil {
		fmt.Fprintf(stderr, "convert mirth channel: %v\n", err)
		return 1
	}
	if strings.TrimSpace(*outDir) != "" {
		if err := mirthimport.WriteResult(res, *outDir); err != nil {
			fmt.Fprintf(stderr, "write converted output: %v\n", err)
			return 1
		}
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]any{
			"name":      res.Input.Name,
			"language":  res.Input.Definition.ScriptLanguage,
			"yaml":      res.YAMLString,
			"libraries": len(res.Libraries),
			"report":    res.Report,
		})
		return 0
	}
	fmt.Fprintf(stdout, "converted Mirth channel %q (%s) mapped=%d notes=%d manual=%d\n",
		res.Input.Name,
		res.Input.Definition.ScriptLanguage,
		res.Report.Counts[string(mirthimport.StatusMapped)],
		res.Report.Counts[string(mirthimport.StatusConvertedWithNotes)],
		res.Report.Counts[string(mirthimport.StatusManualActionRequired)],
	)
	return 0
}

func runFlowImport(args []string, stdout, stderr io.Writer, opts runOptions) int {
	fs := flag.NewFlagSet("flow import", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to joy-connect.toml")
	filePath := fs.String("file", "", "path to Flow YAML file")
	update := fs.Bool("update", false, "update existing flow with matching name")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*filePath) == "" {
		fmt.Fprintln(stderr, "--file is required")
		return 2
	}

	absFile, err := filepath.Abs(*filePath)
	if err != nil {
		fmt.Fprintf(stderr, "resolve flow file: %v\n", err)
		return 1
	}
	raw, err := os.ReadFile(absFile) // #nosec G304 -- operator-provided CLI path
	if err != nil {
		fmt.Fprintf(stderr, "read flow YAML: %v\n", err)
		return 1
	}
	inp, err := flows.ImportYAMLFromDir(raw, filepath.Dir(absFile))
	if err != nil {
		fmt.Fprintf(stderr, "parse flow YAML: %v\n", err)
		return 1
	}
	inp.ActorID = "cli"
	inp.Comment = "cli import"

	cfg, err := loadValidatedConfig(*configPath, opts.lookupEnv, stderr)
	if err != nil {
		return 1
	}
	cpDB, audStore, _, idg, err := openControlStores(cfg, opts)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	defer func() {
		_ = audStore.Close()
		_ = cpDB.Close()
	}()

	flowStore, err := flows.NewStore(cpDB, opts.clock, idg, nil)
	if err != nil {
		fmt.Fprintf(stderr, "init flow store: %v\n", err)
		return 1
	}

	var saved flows.Flow
	action := "flow.import"
	if *update {
		if existing, gErr := flowStore.GetByName(opts.ctx, inp.Name); gErr == nil {
			saved, err = flowStore.Update(opts.ctx, existing.ID, existing.Revision, flows.UpdateInput{
				Name:        inp.Name,
				Description: inp.Description,
				Enabled:     inp.Enabled,
				Group:       inp.Group,
				Tags:        inp.Tags,
				Definition:  inp.Definition,
				UI:          inp.UI,
				Comment:     "cli import update",
				ActorID:     "cli",
			})
			action = "flow.import_update"
		} else {
			saved, err = flowStore.Create(opts.ctx, inp)
		}
	} else {
		saved, err = flowStore.Create(opts.ctx, inp)
	}
	if err != nil {
		fmt.Fprintf(stderr, "import flow failed: %v\n", err)
		return 1
	}

	_, _ = audStore.RecordSync(opts.ctx, audit.Event{
		ActorType:  "cli",
		ActorID:    "cli",
		ActorName:  "cli",
		Action:     action,
		TargetType: "flow",
		TargetID:   saved.ID,
		FlowID:     saved.ID,
		Outcome:    audit.OutcomeSuccess,
		Detail:     map[string]any{"name": saved.Name, "revision": saved.Revision, "file": filepath.Base(absFile)},
	})

	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]any{
			"id":       saved.ID,
			"name":     saved.Name,
			"revision": saved.Revision,
			"enabled":  saved.Enabled,
		})
		return 0
	}
	fmt.Fprintf(stdout, "imported flow id=%s name=%s revision=%d\n", saved.ID, saved.Name, saved.Revision)
	return 0
}

func runFlowExport(args []string, stdout, stderr io.Writer, opts runOptions) int {
	fs := flag.NewFlagSet("flow export", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to joy-connect.toml")
	flowRef := fs.String("flow", "", "flow ID or name")
	outFile := fs.String("out", "", "optional destination YAML file (default stdout)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	ref := strings.TrimSpace(*flowRef)
	if ref == "" {
		fmt.Fprintln(stderr, "--flow is required")
		return 2
	}
	cfg, err := loadValidatedConfig(*configPath, opts.lookupEnv, stderr)
	if err != nil {
		return 1
	}
	cpDB, audStore, _, idg, err := openControlStores(cfg, opts)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	defer func() {
		_ = audStore.Close()
		_ = cpDB.Close()
	}()
	flowStore, err := flows.NewStore(cpDB, opts.clock, idg, nil)
	if err != nil {
		fmt.Fprintf(stderr, "init flow store: %v\n", err)
		return 1
	}
	fl, err := flowStore.Get(opts.ctx, ref)
	if err != nil {
		fl, err = flowStore.GetByName(opts.ctx, ref)
		if err != nil {
			fmt.Fprintf(stderr, "lookup flow %q failed: %v\n", ref, err)
			return 1
		}
	}
	yml, err := flows.ExportYAML(fl)
	if err != nil {
		fmt.Fprintf(stderr, "export YAML failed: %v\n", err)
		return 1
	}
	if strings.TrimSpace(*outFile) != "" {
		if err := os.WriteFile(*outFile, yml, 0o600); err != nil {
			fmt.Fprintf(stderr, "write %s: %v\n", *outFile, err)
			return 1
		}
		fmt.Fprintf(stdout, "exported flow %s (%s) to %s\n", fl.Name, fl.ID, *outFile)
		return 0
	}
	_, _ = stdout.Write(yml)
	return 0
}

func runFlowList(args []string, stdout, stderr io.Writer, opts runOptions) int {
	fs := flag.NewFlagSet("flow list", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to joy-connect.toml")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := loadValidatedConfig(*configPath, opts.lookupEnv, stderr)
	if err != nil {
		return 1
	}
	cpDB, audStore, _, idg, err := openControlStores(cfg, opts)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	defer func() {
		_ = audStore.Close()
		_ = cpDB.Close()
	}()
	flowStore, err := flows.NewStore(cpDB, opts.clock, idg, nil)
	if err != nil {
		fmt.Fprintf(stderr, "init flow store: %v\n", err)
		return 1
	}
	eval, err := authz.NewEvaluator(nil, authz.PolicyConfig{})
	if err != nil {
		fmt.Fprintf(stderr, "init authz evaluator: %v\n", err)
		return 1
	}
	scope := eval.ScopeFilter(authz.Principal{
		ID:       "cli",
		Bindings: []authz.Binding{{RoleName: "admin", ScopeKind: authz.ScopeGlobal}},
	}, authz.PermFlowRead)
	list, err := flowStore.List(opts.ctx, flows.ListFilter{}, scope)
	if err != nil {
		fmt.Fprintf(stderr, "list flows failed: %v\n", err)
		return 1
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(list)
		return 0
	}
	for _, f := range list {
		fmt.Fprintf(stdout, "%s\t%s\tenabled=%v\trev=%d\n", f.ID, f.Name, f.Enabled, f.Revision)
	}
	return 0
}

func runFlowInstallDemos(args []string, stdout, stderr io.Writer, opts runOptions) int {
	fs := flag.NewFlagSet("flow install-demos", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to joy-connect.toml")
	asJSON := fs.Bool("json", false, "output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg, err := loadValidatedConfig(*configPath, opts.lookupEnv, stderr)
	if err != nil {
		return 1
	}
	cpDB, audStore, _, idg, err := openControlStores(cfg, opts)
	if err != nil {
		fmt.Fprintf(stderr, "%v\n", err)
		return 1
	}
	defer func() {
		_ = audStore.Close()
		_ = cpDB.Close()
	}()
	flowStore, err := flows.NewStore(cpDB, opts.clock, idg, nil)
	if err != nil {
		fmt.Fprintf(stderr, "init flow store: %v\n", err)
		return 1
	}
	specs := demoflows.All()
	installed := make([]flows.Flow, 0, len(specs))
	for _, spec := range specs {
		in, err := flows.ImportYAML(spec.YAML)
		if err != nil {
			fmt.Fprintf(stderr, "parse demo flow %s: %v\n", spec.Slug, err)
			return 1
		}
		in.ActorID = "cli"
		existing, err := flowStore.GetByName(opts.ctx, in.Name)
		if err == nil {
			updated, uErr := flowStore.Update(opts.ctx, existing.ID, existing.Revision, flows.UpdateInput{
				Name:        in.Name,
				Description: in.Description,
				Enabled:     in.Enabled,
				Group:       in.Group,
				Tags:        in.Tags,
				Definition:  in.Definition,
				UI:          in.UI,
				Comment:     "Installed/reset built-in demo flow via CLI",
				ActorID:     "cli",
			})
			if uErr != nil {
				fmt.Fprintf(stderr, "update demo flow %s: %v\n", spec.Slug, uErr)
				return 1
			}
			installed = append(installed, updated)
			continue
		}
		if !errs.HasKind(err, errs.KindNotFound) {
			fmt.Fprintf(stderr, "lookup demo flow %s: %v\n", spec.Slug, err)
			return 1
		}
		in.Comment = "Installed built-in demo flow via CLI"
		created, cErr := flowStore.Create(opts.ctx, in)
		if cErr != nil {
			fmt.Fprintf(stderr, "create demo flow %s: %v\n", spec.Slug, cErr)
			return 1
		}
		installed = append(installed, created)
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(installed)
		return 0
	}
	for _, f := range installed {
		fmt.Fprintf(stdout, "%s\t%s\tenabled=%v\trev=%d\n", f.ID, f.Name, f.Enabled, f.Revision)
	}
	return 0
}

// --- Storage purge, reindex & enhanced verify (SPEC §8.9, §11.4) ---

type storageVerifyReport struct {
	VerifiedFiles int      `json:"verified_files"`
	TotalRows     int64    `json:"total_rows"`
	MissingFiles  []string `json:"missing_files,omitempty"`
	OrphanFiles   []string `json:"orphan_files,omitempty"`
	RowMismatches []string `json:"row_mismatches,omitempty"`
	OK            bool     `json:"ok"`
}

func runStorageVerifyImpl(cat *msglog.Catalog, codec *msglog.ParquetCodec, flowID string, asJSON bool, stdout, stderr io.Writer, ctx context.Context) int {
	files, lErr := cat.ListActiveFiles(ctx, flowID)
	if lErr != nil {
		fmt.Fprintf(stderr, "list archive files: %v\n", lErr)
		return 1
	}
	rep := storageVerifyReport{OK: true}
	known := make(map[string]struct{}, len(files))

	for _, fi := range files {
		cleanAbs := filepath.Clean(fi.AbsPath)
		known[cleanAbs] = struct{}{}
		h, oErr := codec.Open(fi.AbsPath)
		if oErr != nil {
			rep.MissingFiles = append(rep.MissingFiles, fi.Path)
			rep.OK = false
			continue
		}
		var fileRows int64
		for _, rg := range h.RowGroups() {
			fileRows += rg.NumRows
		}
		_ = h.Close()
		if fi.Rows > 0 && fileRows != int64(fi.Rows) {
			rep.RowMismatches = append(rep.RowMismatches, fmt.Sprintf("%s: catalog=%d parquet=%d", fi.Path, fi.Rows, fileRows))
			rep.OK = false
			continue
		}
		rep.VerifiedFiles++
		rep.TotalRows += fileRows
	}

	scanRoot := cat.DataDir()
	if flowID != "" {
		if strings.ContainsAny(flowID, "/\\") || flowID == "." || flowID == ".." {
			fmt.Fprintf(stderr, "invalid flow id %q\n", flowID)
			return 1
		}
		scanRoot = filepath.Join(scanRoot, "flow_id="+flowID)
	}
	if _, statErr := os.Stat(scanRoot); statErr == nil { // #nosec G703 -- flowID validated as single path segment under dataDir
		_ = filepath.WalkDir(scanRoot, func(path string, d os.DirEntry, wErr error) error { // #nosec G703 -- flowID validated as single path segment under dataDir
			if wErr != nil || d.IsDir() {
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".parquet") {
				return nil
			}
			if _, ok := known[filepath.Clean(path)]; !ok {
				rel, rErr := filepath.Rel(cat.DataDir(), path)
				if rErr != nil {
					rel = path
				}
				rep.OrphanFiles = append(rep.OrphanFiles, filepath.ToSlash(rel))
				rep.OK = false
			}
			return nil
		})
	}
	sort.Strings(rep.MissingFiles)
	sort.Strings(rep.OrphanFiles)
	sort.Strings(rep.RowMismatches)

	if asJSON {
		_ = json.NewEncoder(stdout).Encode(rep)
	} else if rep.OK {
		fmt.Fprintf(stdout, "storage verify ok: verified_files=%d total_rows=%d\n", rep.VerifiedFiles, rep.TotalRows)
	} else {
		fmt.Fprintf(stderr, "storage verify failed: verified=%d missing=%d orphans=%d row_mismatches=%d\n",
			rep.VerifiedFiles, len(rep.MissingFiles), len(rep.OrphanFiles), len(rep.RowMismatches))
	}
	if !rep.OK {
		return 1
	}
	return 0
}

func runStoragePurgeImpl(
	ctx context.Context,
	cfg *config.EngineConfig,
	opts runOptions,
	cat *msglog.Catalog,
	compactor *msglog.Compactor,
	ring *secrets.KeyRing,
	flowID, idsCSV, reason string,
	asJSON bool,
	stdout, stderr io.Writer,
) int {
	flowID = strings.TrimSpace(flowID)
	if flowID == "" {
		fmt.Fprintln(stderr, "--flow is required for storage purge")
		return 2
	}
	msgIDs, err := parseMessageIDsCSV(idsCSV)
	if err != nil || len(msgIDs) == 0 {
		fmt.Fprintf(stderr, "invalid --ids: %v\n", err)
		return 2
	}
	if strings.TrimSpace(reason) == "" {
		reason = "cli_purge"
	}

	for _, mid := range msgIDs {
		if err := cat.AddTombstone(ctx, flowID, mid, "", reason); err != nil {
			fmt.Fprintf(stderr, "add tombstone for message %d: %v\n", mid, err)
			return 1
		}
	}

	res, err := compactor.CompactFlow(ctx, flowID, msglog.CompactOptions{KeyRing: ring})
	if err != nil {
		fmt.Fprintf(stderr, "purge compaction failed: %v\n", err)
		return 1
	}

	if audStore, aErr := openAuditStore(ctx, cfg, opts); aErr == nil {
		_, _ = audStore.RecordSync(ctx, audit.Event{
			ActorType:  "cli",
			ActorID:    "cli",
			ActorName:  "cli",
			Action:     "storage.purge",
			TargetType: "flow",
			TargetID:   flowID,
			FlowID:     flowID,
			Outcome:    audit.OutcomeSuccess,
			Reason:     reason,
			Detail: map[string]any{
				"tombstoned_ids":  msgIDs,
				"compacted_files": res.CompactedFiles,
				"rows_kept":       res.RowsKept,
				"rows_purged":     res.RowsPurged,
			},
		})
		_ = audStore.Close()
	}

	report := map[string]any{
		"flow_id":             flowID,
		"tombstoned_ids":      msgIDs,
		"compacted_files":     res.CompactedFiles,
		"rows_kept":           res.RowsKept,
		"rows_purged":         res.RowsPurged,
		"trigrams_recomputed": true,
	}
	if asJSON {
		_ = json.NewEncoder(stdout).Encode(report)
	} else {
		fmt.Fprintf(stdout, "storage purge ok: flow=%s tombstoned=%d compacted_files=%d rows_purged=%d rows_kept=%d\n",
			flowID, len(msgIDs), res.CompactedFiles, res.RowsPurged, res.RowsKept)
	}
	return 0
}

func runStorageReindexImpl(
	ctx context.Context,
	compactor *msglog.Compactor,
	flowID, trigramCSV string,
	asJSON bool,
	stdout, stderr io.Writer,
) int {
	flowID = strings.TrimSpace(flowID)
	if flowID == "" {
		fmt.Fprintln(stderr, "--flow is required for storage reindex")
		return 2
	}
	var stages []string
	for _, s := range strings.Split(trigramCSV, ",") {
		st := strings.TrimSpace(s)
		if st != "" {
			stages = append(stages, st)
		}
	}
	n, err := compactor.ReindexFlow(ctx, flowID, stages)
	if err != nil {
		fmt.Fprintf(stderr, "storage reindex failed: %v\n", err)
		return 1
	}
	if asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]any{
			"flow_id":         flowID,
			"reindexed_files": n,
			"trigram_stages":  stages,
		})
	} else {
		fmt.Fprintf(stdout, "storage reindex ok: flow=%s reindexed_files=%d\n", flowID, n)
	}
	return 0
}

func parseMessageIDsCSV(raw string) ([]int64, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, errors.New("at least one message ID is required")
	}
	var out []int64
	seen := make(map[int64]struct{})
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(part)
		if p == "" {
			continue
		}
		v, err := strconv.ParseInt(p, 10, 64)
		if err != nil || v <= 0 {
			return nil, fmt.Errorf("invalid message id %q", p)
		}
		if _, ok := seen[v]; !ok {
			seen[v] = struct{}{}
			out = append(out, v)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("at least one positive message ID is required")
	}
	return out, nil
}

// --- Encrypted complete backups + backup verify (SPEC §11.4, §12.3) ---

func runBackupComplete(args []string, stdout, stderr io.Writer, opts runOptions) int {
	if len(args) > 0 && args[0] == "verify" {
		return runBackupVerify(args[1:], stdout, stderr, opts)
	}
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", "", "path to joy-connect.toml")
	outDir := fs.String("out", "", "destination backup directory")
	asJSON := fs.Bool("json", false, "output manifest as JSON")
	encrypt := fs.Bool("encrypt", false, "encrypt backup files with AES-256-GCM using a separate backup key")
	backupKeyFile := fs.String("backup-key-file", "", "path to separate 32-byte backup key file (never master.key)")
	backupKeyEnv := fs.String("backup-key-env", "", "env var containing separate 32-byte backup key")
	includeData := fs.Bool("include-data", true, "include immutable Parquet archive and content-addressed blobs")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*outDir) == "" {
		fmt.Fprintln(stderr, "--out directory is required")
		return 2
	}
	cfg, err := loadValidatedConfig(*configPath, opts.lookupEnv, stderr)
	if err != nil {
		return 1
	}

	absOut, err := filepath.Abs(*outDir)
	if err != nil {
		fmt.Fprintf(stderr, "resolve out dir: %v\n", err)
		return 1
	}
	if absData, dErr := filepath.Abs(cfg.Storage.DataDir); dErr == nil && strings.EqualFold(absOut, absData) {
		fmt.Fprintln(stderr, "backup output directory must not equal storage.data_dir")
		return 2
	}
	resolvedMK := strings.TrimSpace(cfg.Secrets.MasterKeyFile)
	if resolvedMK == "" {
		resolvedMK = filepath.Join(cfg.Storage.DataDir, "master.key")
	}
	absMK, _ := filepath.Abs(resolvedMK)
	if strings.TrimSpace(cfg.Secrets.MasterKeyFile) != "" && absMK != "" && strings.EqualFold(filepath.Dir(absMK), absOut) {
		fmt.Fprintln(stderr, "backup directory must stay separate from master.key custody location")
		return 2
	}

	var backupKey []byte
	if *encrypt {
		if strings.TrimSpace(*backupKeyFile) == "" && strings.TrimSpace(*backupKeyEnv) == "" {
			fmt.Fprintln(stderr, "--encrypt requires --backup-key-file or --backup-key-env (separate from master.key)")
			return 2
		}
		if strings.TrimSpace(*backupKeyFile) != "" {
			absBK, _ := filepath.Abs(*backupKeyFile)
			if absBK != "" && absMK != "" && strings.EqualFold(absBK, absMK) {
				fmt.Fprintln(stderr, "backup key must be separate from master.key")
				return 2
			}
		}
		backupKey, err = loadRaw32Key(*backupKeyFile, *backupKeyEnv, opts.lookupEnv)
		if err != nil {
			fmt.Fprintf(stderr, "load backup key: %v\n", err)
			return 1
		}
	}

	if err := os.MkdirAll(absOut, 0o700); err != nil {
		fmt.Fprintf(stderr, "create backup dir: %v\n", err)
		return 1
	}
	if err := checkFilePermissions(absOut, true); err != nil {
		fmt.Fprintf(stderr, "backup dir permission check failed: %v\n", err)
		return 1
	}

	var stageDir string
	if *encrypt {
		stageDir = filepath.Join(cfg.Storage.DataDir, "tmp")
		if err := os.MkdirAll(stageDir, 0o700); err != nil {
			fmt.Fprintf(stderr, "create confined backup staging dir: %v\n", err)
			return 1
		}
		if err := checkFilePermissions(stageDir, true); err != nil {
			fmt.Fprintf(stderr, "backup staging dir permission check failed: %v\n", err)
			return 1
		}
	}

	cpDB, err := openControlPlane(opts.ctx, cfg, opts)
	if err != nil {
		fmt.Fprintf(stderr, "open control-plane db: %v\n", err)
		return 1
	}
	cpStage := filepath.Join(absOut, "control-plane.db")
	if *encrypt {
		var sErr error
		cpStage, sErr = uniqueBackupStagePath(stageDir, "control-plane")
		if sErr != nil {
			_ = cpDB.Close()
			fmt.Fprintf(stderr, "allocate backup stage path: %v\n", sErr)
			return 1
		}
		defer func() { _ = os.Remove(cpStage) }()
	}
	if err := cpDB.Backup(opts.ctx, cpStage); err != nil {
		_ = cpDB.Close()
		fmt.Fprintf(stderr, "backup control-plane db: %v\n", err)
		return 1
	}
	_ = cpDB.Close()
	if err := os.Chmod(cpStage, 0o600); err != nil {
		fmt.Fprintf(stderr, "chmod control-plane backup: %v\n", err)
		return 1
	}

	var files []backupFileEntry
	entry, err := finalizeBackupFile(absOut, "control-plane.db", cpStage, *encrypt, backupKey)
	if err != nil {
		fmt.Fprintf(stderr, "finalize control-plane backup: %v\n", err)
		return 1
	}
	files = append(files, entry)

	audSrc := resolvedAuditPath(cfg)
	if _, statErr := os.Stat(audSrc); statErr == nil {
		audStore, err := openAuditStore(opts.ctx, cfg, opts)
		if err != nil {
			fmt.Fprintf(stderr, "open audit db for backup: %v\n", err)
			return 1
		}
		audStage := filepath.Join(absOut, "audit.db")
		if *encrypt {
			var sErr error
			audStage, sErr = uniqueBackupStagePath(stageDir, "audit")
			if sErr != nil {
				_ = audStore.Close()
				fmt.Fprintf(stderr, "allocate audit stage path: %v\n", sErr)
				return 1
			}
			defer func() { _ = os.Remove(audStage) }()
		}
		bErr := audStore.Backup(opts.ctx, audStage)
		_ = audStore.Close()
		if bErr != nil {
			fmt.Fprintf(stderr, "backup audit db: %v\n", bErr)
			return 1
		}
		if err := os.Chmod(audStage, 0o600); err != nil {
			fmt.Fprintf(stderr, "chmod audit backup: %v\n", err)
			return 1
		}
		audEntry, err := finalizeBackupFile(absOut, "audit.db", audStage, *encrypt, backupKey)
		if err != nil {
			fmt.Fprintf(stderr, "finalize audit backup: %v\n", err)
			return 1
		}
		files = append(files, audEntry)
	}

	if *includeData {
		for _, sub := range []struct {
			srcDir string
			prefix string
			ext    string
		}{
			{srcDir: filepath.Join(cfg.Storage.DataDir, "parquet"), prefix: "parquet", ext: ".parquet"},
			{srcDir: filepath.Join(cfg.Storage.DataDir, "blobs", "sha256"), prefix: "blobs/sha256", ext: ""},
		} {
			copied, cErr := copyImmutableTreeToBackup(sub.srcDir, sub.prefix, sub.ext, absOut, *encrypt, backupKey)
			if cErr != nil {
				fmt.Fprintf(stderr, "backup %s files: %v\n", sub.prefix, cErr)
				return 1
			}
			files = append(files, copied...)
		}
	}

	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	manifest := backupManifest{
		CreatedAt:         opts.clock.Now().UTC(),
		EngineVersion:     version.Version,
		Encrypted:         *encrypt,
		MasterKeyExcluded: true,
		Files:             files,
	}
	manBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "marshal manifest: %v\n", err)
		return 1
	}
	if err := os.WriteFile(filepath.Join(absOut, "manifest.json"), manBytes, 0o600); err != nil {
		fmt.Fprintf(stderr, "write manifest.json: %v\n", err)
		return 1
	}

	if *asJSON {
		_, _ = stdout.Write(append(manBytes, '\n'))
		return 0
	}
	fmt.Fprintf(stdout, "backup written to %s (%d files, encrypted=%v; master.key excluded — back it up separately)\n", absOut, len(files), *encrypt)
	return 0
}

func runBackupVerify(args []string, stdout, stderr io.Writer, opts runOptions) int {
	fs := flag.NewFlagSet("backup verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	inDir := fs.String("in", "", "backup directory containing manifest.json")
	backupKeyFile := fs.String("backup-key-file", "", "path to 32-byte backup key file for encrypted backups")
	backupKeyEnv := fs.String("backup-key-env", "", "env var containing 32-byte backup key for encrypted backups")
	decryptTo := fs.String("decrypt-to", "", "optional directory to write decrypted plaintext copies")
	asJSON := fs.Bool("json", false, "output verification report as JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*inDir) == "" {
		fmt.Fprintln(stderr, "--in backup directory is required")
		return 2
	}
	inRoot, err := os.OpenRoot(*inDir)
	if err != nil {
		fmt.Fprintf(stderr, "open backup dir: %v\n", err)
		return 1
	}
	defer inRoot.Close()

	manInfo, err := inRoot.Lstat("manifest.json")
	if err != nil {
		fmt.Fprintf(stderr, "read manifest.json: %v\n", err)
		return 1
	}
	if !manInfo.Mode().IsRegular() {
		fmt.Fprintln(stderr, "manifest.json must be a regular file")
		return 1
	}
	rawMan, err := inRoot.ReadFile("manifest.json")
	if err != nil {
		fmt.Fprintf(stderr, "read manifest.json: %v\n", err)
		return 1
	}
	var man backupManifest
	if err := json.Unmarshal(rawMan, &man); err != nil {
		fmt.Fprintf(stderr, "parse manifest.json: %v\n", err)
		return 1
	}
	if !man.MasterKeyExcluded {
		fmt.Fprintln(stderr, "manifest violates key custody: master_key_excluded must be true")
		return 1
	}
	if found, wErr := containsMasterKey(*inDir); wErr != nil {
		fmt.Fprintf(stderr, "scan backup directory for master.key: %v\n", wErr)
		return 1
	} else if found {
		fmt.Fprintln(stderr, "backup directory illegally contains master.key")
		return 1
	}

	var key []byte
	if man.Encrypted {
		key, err = loadRaw32Key(*backupKeyFile, *backupKeyEnv, opts.lookupEnv)
		if err != nil {
			fmt.Fprintf(stderr, "load backup key for encrypted backup: %v\n", err)
			return 1
		}
	}

	var outRoot *os.Root
	if strings.TrimSpace(*decryptTo) != "" {
		if err := os.MkdirAll(*decryptTo, 0o700); err != nil {
			fmt.Fprintf(stderr, "create decrypt dir: %v\n", err)
			return 1
		}
		outRoot, err = os.OpenRoot(*decryptTo)
		if err != nil {
			fmt.Fprintf(stderr, "open decrypt dir: %v\n", err)
			return 1
		}
		defer outRoot.Close()
	}

	for _, f := range man.Files {
		relName, vErr := validateBackupRelPath(f.Name)
		if vErr != nil {
			fmt.Fprintf(stderr, "invalid manifest entry %q: %v\n", f.Name, vErr)
			return 1
		}
		if strings.EqualFold(path.Base(relName), "master.key") {
			fmt.Fprintln(stderr, "manifest illegally references master.key")
			return 1
		}
		info, lErr := inRoot.Lstat(relName)
		if lErr != nil {
			fmt.Fprintf(stderr, "verify %s: %v\n", f.Name, lErr)
			return 1
		}
		if !info.Mode().IsRegular() {
			fmt.Fprintf(stderr, "verify %s: must be a regular file (symlinks disallowed)\n", f.Name)
			return 1
		}
		got, hErr := hashFileEntryRoot(inRoot, f.Name, relName)
		if hErr != nil {
			fmt.Fprintf(stderr, "verify %s: %v\n", f.Name, hErr)
			return 1
		}
		if got.SizeBytes != f.SizeBytes || got.SHA256 != f.SHA256 {
			fmt.Fprintf(stderr, "integrity mismatch for %s\n", f.Name)
			return 1
		}
		if man.Encrypted || f.Encrypted {
			rawCT, rErr := inRoot.ReadFile(relName)
			if rErr != nil {
				fmt.Fprintf(stderr, "read encrypted %s: %v\n", f.Name, rErr)
				return 1
			}
			plainName, pErr := validateBackupRelPath(strings.TrimSuffix(relName, ".enc"))
			if pErr != nil {
				fmt.Fprintf(stderr, "invalid decrypted target for %q: %v\n", f.Name, pErr)
				return 1
			}
			plain, dErr := decryptBackupBytes(key, plainName, rawCT)
			if dErr != nil {
				fmt.Fprintf(stderr, "decrypt %s failed: %v\n", f.Name, dErr)
				return 1
			}
			if outRoot != nil {
				if dir := path.Dir(plainName); dir != "." && dir != "" {
					if err := rootMkdirAll(outRoot, dir); err != nil {
						fmt.Fprintf(stderr, "create decrypt dir: %v\n", err)
						return 1
					}
				}
				dstFile, oErr := outRoot.OpenFile(plainName, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
				if oErr != nil {
					fmt.Fprintf(stderr, "write decrypted %s: %v\n", plainName, oErr)
					return 1
				}
				_, wErr := dstFile.Write(plain)
				cErr := dstFile.Close()
				if wErr != nil || cErr != nil {
					fmt.Fprintf(stderr, "write decrypted %s: %v\n", plainName, errors.Join(wErr, cErr))
					return 1
				}
			}
		}
	}

	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]any{
			"valid":     true,
			"files":     len(man.Files),
			"encrypted": man.Encrypted,
		})
		return 0
	}
	fmt.Fprintf(stdout, "backup verify ok: files=%d encrypted=%v\n", len(man.Files), man.Encrypted)
	return 0
}

func uniqueBackupStagePath(stageDir, label string) (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return filepath.Join(stageDir, fmt.Sprintf(".%s-%s.plain", label, hex.EncodeToString(b[:]))), nil
}

func validateBackupRelPath(name string) (string, error) {
	if name == "" || strings.TrimSpace(name) != name {
		return "", errors.New("path must be non-empty without surrounding whitespace")
	}
	if strings.ContainsRune(name, '\x00') || strings.ContainsRune(name, '\\') {
		return "", errors.New("path contains invalid characters")
	}
	if strings.HasPrefix(name, "/") || strings.HasSuffix(name, "/") || filepath.IsAbs(name) || filepath.VolumeName(name) != "" {
		return "", errors.New("path must be relative")
	}
	if strings.Contains(name, ":") {
		return "", errors.New("path must not contain drive or volume separator")
	}
	parts := strings.Split(name, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return "", errors.New("path traversal or empty segment is disallowed")
		}
	}
	cleaned := path.Clean(name)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", errors.New("path escapes backup root")
	}
	return cleaned, nil
}

func containsMasterKey(rootDir string) (bool, error) {
	found := false
	err := filepath.WalkDir(rootDir, func(_ string, d os.DirEntry, wErr error) error {
		if wErr != nil {
			return wErr
		}
		if !d.IsDir() && strings.EqualFold(d.Name(), "master.key") {
			found = true
			return filepath.SkipAll
		}
		return nil
	})
	return found, err
}

func rootMkdirAll(r *os.Root, relDir string) error {
	var cur string
	for _, seg := range strings.Split(relDir, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return errors.New("invalid directory segment")
		}
		if cur == "" {
			cur = seg
		} else {
			cur = cur + "/" + seg
		}
		if err := r.Mkdir(cur, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
	}
	return nil
}

func hashFileEntryRoot(r *os.Root, displayName, relPath string) (backupFileEntry, error) {
	f, err := r.Open(relPath)
	if err != nil {
		return backupFileEntry{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return backupFileEntry{}, err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return backupFileEntry{}, err
	}
	return backupFileEntry{
		Name:      displayName,
		SizeBytes: info.Size(),
		SHA256:    hex.EncodeToString(h.Sum(nil)),
	}, nil
}

func finalizeBackupFile(absOut, logicalName, stagePath string, encrypt bool, key []byte) (backupFileEntry, error) {
	if !encrypt {
		return hashFileEntry(logicalName, stagePath)
	}
	defer func() { _ = os.Remove(stagePath) }()
	plain, err := os.ReadFile(stagePath) // #nosec G304 -- internal backup staging path
	if err != nil {
		return backupFileEntry{}, err
	}
	ct, err := encryptBackupBytes(key, logicalName, plain)
	if err != nil {
		return backupFileEntry{}, err
	}
	encName := logicalName + ".enc"
	dst := filepath.Join(absOut, filepath.FromSlash(encName))
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return backupFileEntry{}, err
	}
	if err := os.WriteFile(dst, ct, 0o600); err != nil {
		return backupFileEntry{}, err
	}
	e, err := hashFileEntry(encName, dst)
	if err != nil {
		return backupFileEntry{}, err
	}
	e.Encrypted = true
	return e, nil
}

func copyImmutableTreeToBackup(srcRoot, prefix, requiredExt, absOut string, encrypt bool, key []byte) ([]backupFileEntry, error) {
	root, err := os.OpenRoot(srcRoot)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer func() { _ = root.Close() }()
	var out []backupFileEntry
	err = filepath.WalkDir(srcRoot, func(path string, d os.DirEntry, wErr error) error {
		if wErr != nil || d.IsDir() {
			return wErr
		}
		if strings.HasSuffix(d.Name(), ".tmp") || strings.HasSuffix(d.Name(), ".part") {
			return nil
		}
		if requiredExt != "" && !strings.HasSuffix(d.Name(), requiredExt) {
			return nil
		}
		rel, err := filepath.Rel(srcRoot, path)
		if err != nil {
			return err
		}
		logical := filepath.ToSlash(filepath.Join(prefix, rel))
		plain, err := root.ReadFile(rel)
		if err != nil {
			return err
		}
		var dstName string
		var payload []byte
		if encrypt {
			dstName = logical + ".enc"
			payload, err = encryptBackupBytes(key, logical, plain)
			if err != nil {
				return err
			}
		} else {
			dstName = logical
			payload = plain
		}
		dstPath := filepath.Join(absOut, filepath.FromSlash(dstName))
		if err := os.MkdirAll(filepath.Dir(dstPath), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(dstPath, payload, 0o600); err != nil {
			return err
		}
		entry, err := hashFileEntry(dstName, dstPath)
		if err != nil {
			return err
		}
		entry.Encrypted = encrypt
		out = append(out, entry)
		return nil
	})
	return out, err
}

func loadRaw32Key(filePath, envVar string, lookup config.EnvLookup) ([]byte, error) {
	var raw []byte
	switch {
	case strings.TrimSpace(filePath) != "":
		if err := checkFilePermissions(filePath, false); err != nil {
			return nil, err
		}
		b, err := os.ReadFile(filePath) // #nosec G304 -- operator-provided CLI path
		if err != nil {
			return nil, err
		}
		raw = b
	case strings.TrimSpace(envVar) != "":
		if lookup == nil {
			lookup = os.LookupEnv
		}
		v, ok := lookup(envVar)
		if !ok || strings.TrimSpace(v) == "" {
			return nil, fmt.Errorf("backup key env var %q is not set", envVar)
		}
		raw = []byte(v)
	default:
		return nil, errors.New("backup key file or env var is required")
	}

	if len(raw) == 32 {
		return raw, nil
	}
	trimmed := strings.TrimSpace(string(raw))
	if len(trimmed) == 64 {
		decoded, err := hex.DecodeString(trimmed)
		if err == nil && len(decoded) == 32 {
			return decoded, nil
		}
	}
	return nil, errors.New("backup key must be 32 raw bytes or 64 hex characters")
}

func encryptBackupBytes(key []byte, logicalName string, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	out.WriteString(backupEncMagic)
	out.Write(nonce)
	ct := gcm.Seal(nil, nonce, plaintext, []byte(logicalName))
	out.Write(ct)
	return out.Bytes(), nil
}

func decryptBackupBytes(key []byte, logicalName string, sealed []byte) ([]byte, error) {
	if len(sealed) < len(backupEncMagic)+12+16 || string(sealed[:len(backupEncMagic)]) != backupEncMagic {
		return nil, errors.New("invalid encrypted backup header")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	off := len(backupEncMagic)
	nonce := sealed[off : off+gcm.NonceSize()]
	ct := sealed[off+gcm.NonceSize():]
	return gcm.Open(nil, nonce, ct, []byte(logicalName))
}

// --- Distroless container HEALTHCHECK probe (SPEC §12.3) ---

func runHealthcheck(args []string, stdout, stderr io.Writer, opts runOptions) int {
	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	targetURL := fs.String("url", "http://127.0.0.1:8442/readyz", "readiness probe URL")
	timeout := fs.Duration("timeout", 3*time.Second, "HTTP probe timeout")
	insecure := fs.Bool("insecure-skip-verify", false, "skip TLS verification for loopback self-signed probe")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	var tr http.RoundTripper = &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: *insecure, //nolint:gosec // explicit opt-in flag for self-signed loopback healthcheck
		},
	}
	if opts.httpTransport != nil {
		tr = opts.httpTransport
	}
	client := &http.Client{
		Timeout:   *timeout,
		Transport: tr,
	}
	req, err := http.NewRequestWithContext(opts.ctx, http.MethodGet, *targetURL, nil)
	if err != nil {
		fmt.Fprintf(stderr, "invalid healthcheck url: %v\n", err)
		return 2
	}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Fprintf(stderr, "healthcheck failed: %v\n", err)
		return 1
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintf(stderr, "healthcheck unhealthy: status=%d\n", resp.StatusCode)
		return 1
	}
	fmt.Fprintf(stdout, "ok (%d)\n", resp.StatusCode)
	return 0
}

var _ = ids.NewGenerator
