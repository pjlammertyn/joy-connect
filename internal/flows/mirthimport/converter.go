// SPDX-License-Identifier: MPL-2.0

package mirthimport

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/datatype"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/flows"
)

// ReportStatus classifies how a Mirth Connect construct was migrated.
type ReportStatus string

const (
	StatusMapped               ReportStatus = "mapped"
	StatusConvertedWithNotes   ReportStatus = "converted_with_notes"
	StatusManualActionRequired ReportStatus = "manual_action_required"
)

// ConvertOptions controls target script language and script extraction layout.
type ConvertOptions struct {
	TargetLanguage string // "js" (default) | "lua"
	ExtractScripts bool   // emit file://scripts/... references in YAML output
}

// ReportEntry records one migration item and any operator follow-up notes.
type ReportEntry struct {
	Area       string       `json:"area"`
	SourceName string       `json:"source_name,omitempty"`
	TargetRef  string       `json:"target_ref,omitempty"`
	Status     ReportStatus `json:"status"`
	Summary    string       `json:"summary"`
	Notes      []string     `json:"notes,omitempty"`
}

// MigrationReport summarizes the outcome of converting a Mirth XML channel.
type MigrationReport struct {
	ChannelName     string         `json:"channel_name"`
	SourceChannelID string         `json:"source_channel_id,omitempty"`
	TargetLanguage  string         `json:"target_language"`
	Counts          map[string]int `json:"counts"`
	Items           []ReportEntry  `json:"items"`
}

// ExtractedLibrary holds a converted Mirth code template library file.
type ExtractedLibrary struct {
	Name    string `json:"name"`
	Path    string `json:"path"`
	Content string `json:"content"`
}

// Result contains the validated Joy Connect Flow input, YAML, extracted files, and migration report.
type Result struct {
	Input      flows.CreateInput  `json:"input"`
	YAML       []byte             `json:"-"`
	YAMLString string             `json:"yaml"`
	Scripts    map[string]string  `json:"scripts,omitempty"`
	Libraries  []ExtractedLibrary `json:"libraries,omitempty"`
	Report     MigrationReport    `json:"report"`
}

var nonSlugRe = regexp.MustCompile(`[^a-z0-9_-]+`)
var mirthSegRefRe = regexp.MustCompile(`msg\[['"]([A-Z0-9]{3})['"]\]\[['"]([A-Z0-9.]+)['"]\]`)

func slugify(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = nonSlugRe.ReplaceAllString(s, "_")
	s = strings.Trim(s, "_-")
	if s == "" {
		return "flow"
	}
	return s
}

func sanitizeMetaCol(name string) string {
	var b strings.Builder
	for i, r := range name {
		switch {
		case r >= 'A' && r <= 'Z':
			if i > 0 && b.Len() > 0 {
				prev := name[i-1]
				if prev >= 'a' && prev <= 'z' {
					b.WriteByte('_')
				}
			}
			b.WriteRune(r + ('a' - 'A'))
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), "_")
	if out == "" || (out[0] >= '0' && out[0] <= '9') {
		out = "col_" + out
	}
	if len(out) > 63 {
		out = out[:63]
	}
	return out
}

func mapMirthDataType(dt string) string {
	switch strings.ToUpper(strings.TrimSpace(dt)) {
	case "", "HL7V2":
		return datatype.TypeHL7v2
	case "JSON":
		return datatype.TypeJSON
	case "XML":
		return datatype.TypeXML
	case "FHIR":
		return datatype.TypeFHIR
	case "DICOM":
		return datatype.TypeDICOM
	default:
		return datatype.TypeRaw
	}
}

// Convert parses Mirth Connect channel XML into a validated Joy Connect Flow + migration report.
func Convert(xmlBytes []byte, opts ConvertOptions) (Result, error) {
	lang := strings.ToLower(strings.TrimSpace(opts.TargetLanguage))
	if lang == "" {
		lang = "js"
	}
	if lang != "js" && lang != "lua" {
		return Result{}, errs.Validation("unsupported target language", errs.FieldError{
			Pointer: "/language",
			Code:    "invalid_script_language",
			Message: fmt.Sprintf("unsupported target language %q (want js or lua)", opts.TargetLanguage),
		})
	}

	var ch XMLChannel
	if err := xml.Unmarshal(xmlBytes, &ch); err != nil {
		return Result{}, errs.New(errs.KindBadRequest, "invalid_mirth_xml", fmt.Sprintf("decode Mirth channel XML: %v", err))
	}
	name := strings.TrimSpace(ch.Name)
	if name == "" {
		return Result{}, errs.New(errs.KindBadRequest, "missing_channel_name", "Mirth XML <channel><name> is required")
	}

	enabled := true
	if ch.Enabled != nil {
		enabled = *ch.Enabled
	}
	var tags []string
	if ch.ExportData != nil {
		tags = append(tags, ch.ExportData.Metadata.Tags...)
	}

	report := MigrationReport{
		ChannelName:     name,
		SourceChannelID: strings.TrimSpace(ch.ID),
		TargetLanguage:  lang,
		Counts: map[string]int{
			string(StatusMapped):               0,
			string(StatusConvertedWithNotes):   0,
			string(StatusManualActionRequired): 0,
		},
	}
	addReport := func(e ReportEntry) {
		report.Counts[string(e.Status)]++
		report.Items = append(report.Items, e)
	}

	// Metadata columns
	var metaCols []flows.MetadataColumn
	seenCols := make(map[string]struct{})
	for _, mc := range ch.Properties.MetaDataColumns {
		colName := sanitizeMetaCol(mc.Name)
		if _, dup := seenCols[colName]; dup {
			continue
		}
		seenCols[colName] = struct{}{}
		colType := flows.MetaString
		switch strings.ToUpper(strings.TrimSpace(mc.Type)) {
		case "NUMBER":
			colType = flows.MetaDouble
		case "BOOLEAN":
			colType = flows.MetaBool
		case "TIMESTAMP":
			colType = flows.MetaTimestamp
		}
		metaCols = append(metaCols, flows.MetadataColumn{
			Name:    colName,
			Type:    colType,
			Indexed: true,
		})
		notes := []string(nil)
		st := StatusMapped
		if colName != mc.Name {
			st = StatusConvertedWithNotes
			notes = append(notes, fmt.Sprintf("column renamed %q -> %q to satisfy [a-z][a-z0-9_]*", mc.Name, colName))
		}
		if strings.TrimSpace(mc.MappingName) != "" {
			st = StatusConvertedWithNotes
			notes = append(notes, fmt.Sprintf("populate via ctx.metadata.set(%q, ctx.flow_map.get(%q))", colName, mc.MappingName))
		}
		addReport(ReportEntry{
			Area:       "metadata_column",
			SourceName: mc.Name,
			TargetRef:  colName,
			Status:     st,
			Summary:    fmt.Sprintf("metadata column %s (%s)", colName, colType),
			Notes:      notes,
		})
	}

	initialState := flows.InitialStateStarted
	switch strings.ToUpper(strings.TrimSpace(ch.Properties.InitialState)) {
	case "", "STARTED":
		initialState = flows.InitialStateStarted
	case "STOPPED":
		initialState = flows.InitialStateStopped
	case "PAUSED":
		initialState = flows.InitialStateStopped
		addReport(ReportEntry{
			Area:       "initial_state",
			SourceName: ch.Properties.InitialState,
			TargetRef:  string(initialState),
			Status:     StatusConvertedWithNotes,
			Summary:    "Mirth initialState PAUSED mapped to stopped",
			Notes:      []string{"Joy Connect supports started and stopped initial states"},
		})
	}

	def := flows.Definition{
		ScriptLanguage: lang,
		InitialState:   initialState,
		Storage: flows.StorageConfig{
			Preset:          flows.PresetProduction,
			MetadataColumns: metaCols,
		},
	}

	// Lifecycle / channel-level scripts
	def.Scripts.Preprocess = convertHookScript("preprocess", ch.PreprocessingScript, lang, false, addReport)
	def.Scripts.Postprocess = convertHookScript("postprocess", ch.PostprocessingScript, lang, false, addReport)
	def.Scripts.OnDeploy = convertHookScript("on_deploy", ch.DeployScript, lang, false, addReport)
	def.Scripts.OnUndeploy = convertHookScript("on_undeploy", ch.UndeployScript, lang, false, addReport)

	// Source node
	srcNode := convertConnector(ch.SourceConnector, flows.NodeInput, "source", slugify(name), lang, addReport)
	def.Nodes = append(def.Nodes, srcNode)

	// Destination nodes + edges
	for idx, dest := range ch.DestinationList.Items {
		id := fmt.Sprintf("dest_%d", idx+1)
		dn := convertConnector(dest, flows.NodeOutput, id, slugify(name), lang, addReport)
		edge := flows.Edge{
			From:        srcNode.ID,
			To:          dn.ID,
			Filter:      dn.Filter,
			Transformer: dn.Transformer,
		}
		dn.Filter = nil
		dn.Transformer = nil
		def.Nodes = append(def.Nodes, dn)
		def.Edges = append(def.Edges, edge)
	}
	if len(ch.DestinationList.Items) == 0 {
		noop := flows.Node{
			ID:           "dest_1",
			Name:         "Default Sink",
			Kind:         flows.NodeOutput,
			Type:         "noop",
			InboundType:  srcNode.OutboundType,
			OutboundType: srcNode.OutboundType,
		}
		def.Nodes = append(def.Nodes, noop)
		def.Edges = append(def.Edges, flows.Edge{From: srcNode.ID, To: noop.ID})
		addReport(ReportEntry{
			Area:      "destination",
			TargetRef: noop.ID,
			Status:    StatusConvertedWithNotes,
			Summary:   "channel had no destinations; synthesized noop sink",
		})
	}

	if fe := flows.ValidateFlow(name, def, nil); len(fe) > 0 {
		return Result{}, errs.Validation("converted Mirth channel failed flow validation", fe...)
	}

	// Code Template Libraries
	ext := ".js"
	if lang == "lua" {
		ext = ".lua"
	}
	var libs []ExtractedLibrary
	for _, lib := range ch.CodeTemplateLibs {
		var body strings.Builder
		fmt.Fprintf(&body, "// Imported from Mirth Code Template Library %q (convert into published library module)\n", lib.Name)
		for _, tmpl := range lib.Templates {
			code := strings.TrimSpace(tmpl.Code)
			if code == "" {
				code = strings.TrimSpace(tmpl.LegacyCode)
			}
			fmt.Fprintf(&body, "// --- Template: %s (%s) ---\n%s\n\n", tmpl.Name, tmpl.Type, translateSnippet(code, lang))
		}
		libPath := "libraries/" + slugify(lib.Name) + ext
		libs = append(libs, ExtractedLibrary{
			Name:    lib.Name,
			Path:    libPath,
			Content: body.String(),
		})
		addReport(ReportEntry{
			Area:       "code_template_library",
			SourceName: lib.Name,
			TargetRef:  libPath,
			Status:     StatusConvertedWithNotes,
			Summary:    fmt.Sprintf("extracted %d templates to %s", len(lib.Templates), libPath),
			Notes:      []string{"Publish library via /api/v1/libraries and import with require(\"" + slugify(lib.Name) + "\")"},
		})
	}

	inp := flows.CreateInput{
		Name:        name,
		Description: strings.TrimSpace(ch.Description),
		Enabled:     enabled,
		Tags:        tags,
		Definition:  def,
		Comment:     "Imported from Mirth Connect XML",
	}

	// Build YAML copy (optionally extracting scripts to file://scripts/...)
	yamlDef := cloneDefinitionForYAML(def)
	extractedScripts := make(map[string]string)
	if opts.ExtractScripts {
		extractDefScripts(&yamlDef, extractedScripts, ext)
	}
	ymlBytes, err := flows.ExportYAML(flows.Flow{
		Name:        inp.Name,
		Description: inp.Description,
		Enabled:     inp.Enabled,
		Tags:        inp.Tags,
		Definition:  yamlDef,
	})
	if err != nil {
		return Result{}, err
	}

	return Result{
		Input:      inp,
		YAML:       ymlBytes,
		YAMLString: string(ymlBytes),
		Scripts:    extractedScripts,
		Libraries:  libs,
		Report:     report,
	}, nil
}

// WriteResult writes the YAML flow, extracted script files, libraries, and migration-report.json to outDir.
func WriteResult(res Result, outDir string) error {
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return err
	}
	absOut, err := filepath.Abs(outDir)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(absOut)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	writeInRoot := func(relSlash string, data []byte) error {
		clean := path.Clean(strings.TrimSpace(relSlash))
		if clean == "" || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") || strings.ContainsRune(clean, 0) {
			return fmt.Errorf("refusing to write path %q outside output directory", relSlash)
		}
		if err := mkdirAllInRoot(root, path.Dir(clean)); err != nil {
			return err
		}
		f, err := root.OpenFile(filepath.FromSlash(clean), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		_, wErr := f.Write(data)
		cErr := f.Close()
		if wErr != nil {
			return wErr
		}
		return cErr
	}

	slug := slugify(res.Input.Name)
	if err := writeInRoot(slug+".yaml", res.YAML); err != nil {
		return err
	}
	for rel, content := range res.Scripts {
		if err := writeInRoot(filepath.ToSlash(rel), []byte(content)); err != nil {
			return err
		}
	}
	for _, lib := range res.Libraries {
		if err := writeInRoot(filepath.ToSlash(lib.Path), []byte(lib.Content)); err != nil {
			return err
		}
	}
	repBytes, err := json.MarshalIndent(res.Report, "", "  ")
	if err != nil {
		return err
	}
	return writeInRoot("migration-report.json", repBytes)
}

func mkdirAllInRoot(root *os.Root, dirSlash string) error {
	clean := path.Clean(dirSlash)
	if clean == "." || clean == "" || clean == "/" {
		return nil
	}
	cur := ""
	for _, p := range strings.Split(clean, "/") {
		if p == "" || p == "." {
			continue
		}
		if p == ".." {
			return fmt.Errorf("path escapes output directory")
		}
		if cur == "" {
			cur = p
		} else {
			cur += "/" + p
		}
		if err := root.Mkdir(filepath.FromSlash(cur), 0o750); err != nil && !os.IsExist(err) {
			return err
		}
	}
	return nil
}

var jdbcSensitiveParamRe = regexp.MustCompile(`(?i)\b(password|pwd|token|secret)=([^;&\s]+)`)

func scrubJDBCURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	// Strip jdbc: prefix for standard URL parsing when possible
	prefix := ""
	rest := trimmed
	if strings.HasPrefix(strings.ToLower(trimmed), "jdbc:") {
		prefix = trimmed[:5]
		rest = trimmed[5:]
	}
	if u, err := url.Parse(rest); err == nil && u.Scheme != "" {
		if u.User != nil {
			u.User = url.User("[REDACTED]")
		}
		if u.RawQuery != "" {
			q := u.Query()
			changed := false
			for k := range q {
				lk := strings.ToLower(k)
				if lk == "password" || lk == "pwd" || lk == "token" || lk == "secret" {
					q.Set(k, "[REDACTED]")
					changed = true
				}
			}
			if changed {
				u.RawQuery = q.Encode()
			}
		}
		rest = u.String()
	}
	// Also scrub semicolon-delimited JDBC params (e.g. SQL Server ;password=foo)
	rest = jdbcSensitiveParamRe.ReplaceAllString(rest, "$1=[REDACTED]")
	return prefix + rest
}

func convertConnector(c XMLConnector, kind flows.NodeKind, id, channelSlug, lang string, addReport func(ReportEntry)) flows.Node {
	inDT := datatype.TypeHL7v2
	outDT := datatype.TypeHL7v2
	if c.Transformer != nil {
		if c.Transformer.InboundDataType != "" {
			inDT = mapMirthDataType(c.Transformer.InboundDataType)
		}
		if c.Transformer.OutboundDataType != "" {
			outDT = mapMirthDataType(c.Transformer.OutboundDataType)
		} else {
			outDT = inDT
		}
	}

	connType, props, notes, status := mapConnectorTransport(c, kind, id, channelSlug, lang)
	rawProps, _ := json.Marshal(props)
	addReport(ReportEntry{
		Area:       string(kind),
		SourceName: defaultName(c.Name, id),
		TargetRef:  id + " (" + connType + ")",
		Status:     status,
		Summary:    fmt.Sprintf("mapped Mirth %s -> Joy Connect %s", defaultName(c.TransportName, c.Properties.Class), connType),
		Notes:      notes,
	})

	node := flows.Node{
		ID:                  id,
		Name:                c.Name,
		Kind:                kind,
		Type:                connType,
		Enabled:             c.Enabled,
		InboundType:         inDT,
		OutboundType:        outDT,
		Properties:          rawProps,
		Filter:              convertFilter(id, c.Filter, lang, addReport),
		Transformer:         convertTransformer(id, "transformer", "transform", c.Transformer, lang, addReport),
		ResponseTransformer: convertTransformer(id, "response_transformer", "transform_response", c.ResponseTransformer, lang, addReport),
		Template:            convertTemplate(c.Properties.Template),
	}

	if kind == flows.NodeOutput {
		qMode := "never"
		if c.Properties.UseQueue {
			qMode = "queue_always"
		}
		threads := c.Properties.QueueThreads
		if threads <= 0 {
			threads = 1
		}
		var retry map[string]any
		if c.Properties.MaxRetryCount > 0 || c.Properties.RetryIntervalMs > 0 {
			retry = map[string]any{}
			if c.Properties.MaxRetryCount > 0 {
				retry["max_attempts"] = c.Properties.MaxRetryCount
			}
			if c.Properties.RetryIntervalMs > 0 {
				retry["initial_delay_ms"] = c.Properties.RetryIntervalMs
			}
		}
		node.Queue = &flows.QueueConfig{
			Mode:    qMode,
			Threads: threads,
			Retry:   retry,
		}
	}
	return node
}

func mapConnectorTransport(c XMLConnector, kind flows.NodeKind, id, channelSlug, lang string) (string, map[string]any, []string, ReportStatus) {
	tn := strings.ToLower(strings.TrimSpace(c.TransportName + " " + c.Properties.Class))
	p := c.Properties
	var notes []string

	switch {
	case strings.Contains(tn, "llp") || strings.Contains(tn, "tcp"):
		if kind == flows.NodeInput {
			port := parsePort(firstNonEmpty(p.ListenerPort, p.Port), 6661)
			ackPol := "AFTER_ALL_DESTINATIONS"
			if strings.EqualFold(strings.TrimSpace(p.RespondAfterProc), "0") {
				ackPol = "ON_RECEIPT_STORED"
			}
			return "mllp", map[string]any{
				"listen_address": firstNonEmpty(p.ListenerHost, p.Host, "0.0.0.0"),
				"port":           port,
				"ack_policy":     ackPol,
			}, nil, StatusMapped
		}
		port := parsePort(firstNonEmpty(p.RemotePort, p.Port), 6661)
		return "mllp", map[string]any{
			"host": firstNonEmpty(p.RemoteAddress, p.Host, "127.0.0.1"),
			"port": port,
		}, nil, StatusMapped

	case strings.Contains(tn, "file"):
		scheme := strings.ToLower(strings.TrimSpace(p.Scheme))
		if scheme == "" {
			scheme = "local"
		}
		if scheme == "file" {
			scheme = "local"
		}
		vfsProps := map[string]any{
			"scheme": scheme,
		}
		if scheme != "local" {
			vfsProps["host"] = firstNonEmpty(p.Host, p.RemoteAddress)
			if pt := parsePort(p.Port, 0); pt > 0 {
				vfsProps["port"] = pt
			}
			if p.Username != "" {
				vfsProps["username"] = p.Username
			}
			if strings.TrimSpace(p.Password) != "" {
				secName := fmt.Sprintf("mirth_%s_%s_password", channelSlug, id)
				vfsProps["password_ref"] = "${secret:" + secName + "}"
				notes = append(notes, fmt.Sprintf("plaintext connector password redacted to ${secret:%s}; provision in secrets store", secName))
			}
			if p.Share != "" {
				vfsProps["share"] = p.Share
			}
			if p.Domain != "" {
				vfsProps["domain"] = p.Domain
			}
		} else {
			vfsProps["base_path"] = firstNonEmpty(p.Directory, p.Host, "/var/spool/joy-connect")
		}
		if kind == flows.NodeInput {
			props := map[string]any{"vfs": vfsProps}
			if p.FileFilter != "" {
				props["glob"] = p.FileFilter
			}
			st := StatusMapped
			if len(notes) > 0 {
				st = StatusConvertedWithNotes
			}
			return "file", props, notes, st
		}
		props := map[string]any{"vfs": vfsProps}
		if p.OutputPattern != "" {
			props["filename_pattern"] = p.OutputPattern
		}
		st := StatusMapped
		if len(notes) > 0 {
			st = StatusConvertedWithNotes
		}
		return "file", props, notes, st

	case strings.Contains(tn, "http"):
		if kind == flows.NodeInput {
			return "http-listener", map[string]any{
				"listen_address": firstNonEmpty(p.ListenerHost, p.Host, "0.0.0.0"),
				"port":           parsePort(firstNonEmpty(p.ListenerPort, p.Port), 8080),
				"path":           firstNonEmpty(p.ContextPath, "/"),
			}, nil, StatusMapped
		}
		props := map[string]any{
			"url":    firstNonEmpty(p.URL, "https://example.invalid/ingest"),
			"method": strings.ToUpper(firstNonEmpty(p.Method, "POST")),
		}
		if p.ContentType != "" {
			props["content_type"] = p.ContentType
		}
		if strings.TrimSpace(p.Password) != "" {
			secName := fmt.Sprintf("mirth_%s_%s_password", channelSlug, id)
			props["password_ref"] = "${secret:" + secName + "}"
			notes = append(notes, fmt.Sprintf("HTTP password redacted to ${secret:%s}", secName))
			return "http-sender", props, notes, StatusConvertedWithNotes
		}
		return "http-sender", props, nil, StatusMapped

	case strings.Contains(tn, "database") || strings.Contains(tn, "jdbc"):
		connType := "script-dest"
		if kind == flows.NodeInput {
			connType = "script-source"
		}
		notes = append(notes,
			"Mirth JDBC Database connector mapped to Joy Connect script connector; configure a named DB connection profile & flow grant (`db.query`/`db.exec`)",
		)
		if p.Driver != "" || p.URL != "" {
			notes = append(notes, fmt.Sprintf("original JDBC driver=%q url=%q", p.Driver, scrubJDBCURL(p.URL)))
		}
		if strings.TrimSpace(p.Password) != "" {
			notes = append(notes, "inline JDBC password was redacted")
		}
		sqlHint := firstNonEmpty(strings.TrimSpace(p.SelectQuery), strings.TrimSpace(p.UpdateQuery), "-- add SQL")
		code := formatCommentBlock(lang, "TODO: configure DB profile grant and execute SQL:\n"+sqlHint)
		return connType, map[string]any{"code": code}, notes, StatusManualActionRequired

	case strings.Contains(tn, "channel") || strings.Contains(tn, "vm"):
		if kind == flows.NodeOutput {
			notes = append(notes, fmt.Sprintf("verify target_flow_id %q and add source flow grant accept_from on target flow", p.ChannelID))
			return "flow-writer", map[string]any{
				"target_flow_id": p.ChannelID,
			}, notes, StatusManualActionRequired
		}
		return "flow-reader", map[string]any{}, []string{"verify upstream flow-writer references"}, StatusManualActionRequired

	case strings.Contains(tn, "javascript") || strings.Contains(tn, "script"):
		connType := "script-dest"
		entry := "send"
		if kind == flows.NodeInput {
			connType = "script-source"
			entry = "poll"
		}
		notes = append(notes, "Review converted script connector entry function "+entry+"()")
		return connType, map[string]any{"code": wrapConnectorScript(entry, p.Script, lang)}, notes, StatusConvertedWithNotes

	default:
		notes = append(notes, fmt.Sprintf("unsupported Mirth transport %q; replaced with noop placeholder", defaultName(c.TransportName, c.Properties.Class)))
		return "noop", map[string]any{}, notes, StatusManualActionRequired
	}
}

func convertFilter(nodeID string, f *XMLFilter, lang string, addReport func(ReportEntry)) *flows.ScriptSpec {
	if f == nil || len(f.Elements.Steps) == 0 {
		return nil
	}
	var parts []string
	hasCustomJS := false
	for _, st := range f.Elements.Steps {
		if st.Enabled != nil && !*st.Enabled {
			continue
		}
		tag := strings.ToLower(st.TagName)
		switch {
		case strings.Contains(tag, "rulebuilder"):
			expr := convertRuleBuilderCond(st.Field, st.Condition, st.Values, lang)
			op := strings.ToUpper(strings.TrimSpace(st.Operator))
			if len(parts) > 0 {
				if op == "OR" {
					parts = append(parts, orOp(lang), expr)
				} else {
					parts = append(parts, andOp(lang), expr)
				}
			} else {
				parts = append(parts, expr)
			}
		case strings.Contains(tag, "javascript"):
			hasCustomJS = true
			if lang == "js" {
				parts = append(parts, fmt.Sprintf("/* %s */ (%s)", defaultName(st.Name, "js rule"), wrapInlineRule(translateSnippet(st.Script, "js"))))
			} else {
				parts = append(parts, fmt.Sprintf("-- TODO(port Mirth JS rule %q):\n-- %s", st.Name, indentComments(st.Script, "-- ")))
			}
		}
	}
	if len(parts) == 0 {
		return nil
	}

	var code string
	if lang == "js" {
		if hasCustomJS {
			code = "function filter(msg, ctx) {\n  " + strings.Join(parts, "\n  ") + "\n  return true;\n}\n"
		} else {
			code = "function filter(msg, ctx) {\n  return " + strings.Join(parts, " ") + ";\n}\n"
		}
	} else {
		if hasCustomJS {
			code = "function filter(msg, ctx)\n" + strings.Join(parts, "\n") + "\n  return true\nend\n"
		} else {
			code = "function filter(msg, ctx)\n  return " + strings.Join(parts, " ") + "\nend\n"
		}
	}

	status := StatusMapped
	var notes []string
	if hasCustomJS {
		status = StatusConvertedWithNotes
		notes = append(notes, "JavaScript filter rule embedded; review Mirth $c/$gc map and return semantics")
	}
	addReport(ReportEntry{
		Area:      "filter",
		TargetRef: nodeID + ".filter",
		Status:    status,
		Summary:   fmt.Sprintf("converted %d Mirth filter rule(s)", len(f.Elements.Steps)),
		Notes:     notes,
	})
	sum := sha256.Sum256([]byte(code))
	return &flows.ScriptSpec{
		Language:   lang,
		Script:     code,
		SourceHash: "sha256:" + hex.EncodeToString(sum[:]),
	}
}

func convertTransformer(nodeID, role, fnName string, tx *XMLTransformer, lang string, addReport func(ReportEntry)) *flows.ScriptSpec {
	if tx == nil || len(tx.Elements.Steps) == 0 {
		return nil
	}
	var body []string
	hasNotes := false
	hasManual := false
	var notes []string

	for _, st := range tx.Elements.Steps {
		if st.Enabled != nil && !*st.Enabled {
			continue
		}
		tag := strings.ToLower(st.TagName)
		switch {
		case strings.Contains(tag, "mapper"):
			targetMap := mapTargetExpr(st.Scope, lang)
			src := convertMirthMapping(st.Mapping, st.DefaultValue, lang)
			if lang == "js" {
				body = append(body, fmt.Sprintf("  %s.set(%q, %s);", targetMap, st.Variable, src))
			} else {
				body = append(body, fmt.Sprintf("  %s:set(%q, %s)", targetMap, st.Variable, src))
			}
		case strings.Contains(tag, "messagebuilder"):
			targetPath := normalizeMirthPath(st.MessageSegment)
			src := convertMirthMapping(st.Mapping, st.DefaultValue, lang)
			if lang == "js" {
				body = append(body, fmt.Sprintf("  msg.set(%q, %s);", targetPath, src))
			} else {
				body = append(body, fmt.Sprintf("  msg:set(%q, %s)", targetPath, src))
			}
		case strings.Contains(tag, "xslt"):
			hasManual = true
			notes = append(notes, fmt.Sprintf("XSLT step %q has no automatic XSLT 1.0/2.0 runtime; convert to xml/convert helpers", st.Name))
			body = append(body, formatCommentBlock(lang, "TODO(manual XSLT conversion for step "+st.Name+")"))
		default:
			hasNotes = true
			notes = append(notes, fmt.Sprintf("step %q translated; verify Mirth map/HL7 API calls", defaultName(st.Name, "js")))
			body = append(body, indentCode(translateSnippet(st.Script, lang), "  "))
		}
	}

	if len(body) == 0 {
		return nil
	}
	var code string
	retLine := "  return msg;"
	if fnName == "transform_response" {
		retLine = "  return null;"
	}
	if lang == "js" {
		code = fmt.Sprintf("function %s(msg, ctx) {\n%s\n%s\n}\n", fnName, strings.Join(body, "\n"), retLine)
	} else {
		lRet := "  return msg"
		if fnName == "transform_response" {
			lRet = "  return nil"
		}
		code = fmt.Sprintf("function %s(msg, ctx)\n%s\n%s\nend\n", fnName, strings.Join(body, "\n"), lRet)
	}

	status := StatusMapped
	if hasManual {
		status = StatusManualActionRequired
	} else if hasNotes {
		status = StatusConvertedWithNotes
	}
	addReport(ReportEntry{
		Area:      role,
		TargetRef: nodeID + "." + role,
		Status:    status,
		Summary:   fmt.Sprintf("converted %d %s step(s)", len(tx.Elements.Steps), role),
		Notes:     notes,
	})
	sum := sha256.Sum256([]byte(code))
	return &flows.ScriptSpec{
		Language:   lang,
		Script:     code,
		SourceHash: "sha256:" + hex.EncodeToString(sum[:]),
	}
}

func convertHookScript(role, raw, lang string, isConnector bool, addReport func(ReportEntry)) *flows.ScriptSpec {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || isTrivialMirthScript(trimmed) {
		return nil
	}
	fn := map[string]string{
		"preprocess":  "preprocess",
		"postprocess": "postprocess",
		"on_deploy":   "on_deploy",
		"on_undeploy": "on_undeploy",
	}[role]
	args := "ctx"
	if role == "preprocess" {
		args = "message, ctx"
	}
	var code string
	if lang == "js" {
		ret := ""
		if role == "preprocess" {
			ret = "\n  return message;"
		}
		code = fmt.Sprintf("function %s(%s) {\n%s%s\n}\n", fn, args, indentCode(translateSnippet(trimmed, "js"), "  "), ret)
	} else {
		ret := ""
		if role == "preprocess" {
			ret = "\n  return message"
		}
		code = fmt.Sprintf("function %s(%s)\n%s%s\nend\n", fn, args, indentCode(translateSnippet(trimmed, "lua"), "  "), ret)
	}
	_ = isConnector
	addReport(ReportEntry{
		Area:      role,
		TargetRef: role,
		Status:    StatusConvertedWithNotes,
		Summary:   "converted channel " + role + " script",
		Notes:     []string{"Review Mirth $c/$gc/$g map translations"},
	})
	sum := sha256.Sum256([]byte(code))
	return &flows.ScriptSpec{
		Language:   lang,
		Script:     code,
		SourceHash: "sha256:" + hex.EncodeToString(sum[:]),
	}
}

func translateSnippet(src, lang string) string {
	s := strings.TrimSpace(src)
	if s == "" {
		return ""
	}
	if lang == "js" {
		s = mirthSegRefRe.ReplaceAllStringFunc(s, func(m string) string {
			sub := mirthSegRefRe.FindStringSubmatch(m)
			if len(sub) == 3 {
				return fmt.Sprintf("msg.get(%q)", normalizeMirthPath(sub[2]))
			}
			return m
		})
		r := strings.NewReplacer(
			"logger.info(", "ctx.log.info(",
			"logger.warn(", "ctx.log.warn(",
			"logger.error(", "ctx.log.error(",
			"logger.debug(", "ctx.log.debug(",
			"$c(", "ctx.connector_map.get(",
			"$gc(", "ctx.global_flow_map.get(",
			"$g(", "ctx.global_map.get(",
			"$s(", "ctx.source_map.get(",
			"channelMap.put(", "ctx.flow_map.set(",
			"channelMap.get(", "ctx.flow_map.get(",
			"connectorMap.put(", "ctx.connector_map.set(",
			"connectorMap.get(", "ctx.connector_map.get(",
		)
		return r.Replace(s)
	}
	// Lua hint output
	return "-- Converted Mirth JS (review for Lua 5.1 syntax):\n" + indentComments(s, "-- ")
}

func convertMirthMapping(mapping, defVal, lang string) string {
	m := strings.TrimSpace(mapping)
	if strings.HasPrefix(m, "msg[") {
		if sub := mirthSegRefRe.FindStringSubmatch(m); len(sub) == 3 {
			path := normalizeMirthPath(sub[2])
			if lang == "js" {
				if defVal != "" {
					return fmt.Sprintf("(msg.get(%q) || %q)", path, defVal)
				}
				return fmt.Sprintf("(msg.get(%q) || \"\")", path)
			}
			if defVal != "" {
				return fmt.Sprintf("(msg:get(%q) or %q)", path, defVal)
			}
			return fmt.Sprintf("(msg:get(%q) or \"\")", path)
		}
	}
	return fmt.Sprintf("%q", firstNonEmpty(m, defVal))
}

func convertRuleBuilderCond(field, cond string, values []string, lang string) string {
	path := normalizeMirthPath(field)
	val := ""
	if len(values) > 0 {
		val = values[0]
	}
	var getter string
	if lang == "js" {
		getter = fmt.Sprintf("(msg.get(%q) || \"\")", path)
	} else {
		getter = fmt.Sprintf("(msg:get(%q) or \"\")", path)
	}
	c := strings.ToUpper(strings.TrimSpace(cond))
	switch c {
	case "EXISTS":
		if lang == "js" {
			return fmt.Sprintf("msg.exists(%q)", path)
		}
		return fmt.Sprintf("msg:exists(%q)", path)
	case "NOT_EXIST", "DOES_NOT_EXIST":
		if lang == "js" {
			return fmt.Sprintf("!msg.exists(%q)", path)
		}
		return fmt.Sprintf("not msg:exists(%q)", path)
	case "NOT_EQUAL":
		if lang == "js" {
			return fmt.Sprintf("%s !== %q", getter, val)
		}
		return fmt.Sprintf("%s ~= %q", getter, val)
	case "CONTAINS":
		if lang == "js" {
			return fmt.Sprintf("%s.indexOf(%q) !== -1", getter, val)
		}
		return fmt.Sprintf("string.find(%s, %q, 1, true) ~= nil", getter, val)
	default: // EQUALS
		if lang == "js" {
			return fmt.Sprintf("%s === %q", getter, val)
		}
		return fmt.Sprintf("%s == %q", getter, val)
	}
}

func normalizeMirthPath(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "msg[") {
		if sub := mirthSegRefRe.FindStringSubmatch(s); len(sub) == 3 {
			s = sub[2]
		}
	}
	return s
}

func mapTargetExpr(scope, lang string) string {
	switch strings.ToUpper(strings.TrimSpace(scope)) {
	case "CONNECTOR":
		return "ctx.connector_map"
	case "GLOBAL_CHANNEL":
		return "ctx.global_flow_map"
	case "GLOBAL":
		return "ctx.global_map"
	default:
		_ = lang
		return "ctx.flow_map"
	}
}

func convertTemplate(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if strings.Contains(trimmed, "${message.encodedData}") {
		return strings.ReplaceAll(trimmed, "${message.encodedData}", "${message.toString()}")
	}
	return trimmed
}

func wrapConnectorScript(entry, raw, lang string) string {
	if lang == "js" {
		return fmt.Sprintf("function %s(ctx) {\n%s\n}\n", entry, indentCode(translateSnippet(raw, "js"), "  "))
	}
	return fmt.Sprintf("function %s(ctx)\n%s\nend\n", entry, indentCode(translateSnippet(raw, "lua"), "  "))
}

func isTrivialMirthScript(s string) bool {
	return s == "return;" || s == "return message;" || s == "return"
}

func cloneDefinitionForYAML(def flows.Definition) flows.Definition {
	out := def
	out.Nodes = append([]flows.Node(nil), def.Nodes...)
	for i := range out.Nodes {
		n := &out.Nodes[i]
		n.Filter = cloneScriptSpec(n.Filter)
		n.Transformer = cloneScriptSpec(n.Transformer)
		n.ResponseTransformer = cloneScriptSpec(n.ResponseTransformer)
	}
	out.Edges = append([]flows.Edge(nil), def.Edges...)
	for i := range out.Edges {
		e := &out.Edges[i]
		e.Filter = cloneScriptSpec(e.Filter)
		e.Transformer = cloneScriptSpec(e.Transformer)
		e.Filters = cloneEdgeScriptSteps(e.Filters)
		e.Transformers = cloneEdgeScriptSteps(e.Transformers)
	}
	out.Scripts.Preprocess = cloneScriptSpec(def.Scripts.Preprocess)
	out.Scripts.Postprocess = cloneScriptSpec(def.Scripts.Postprocess)
	out.Scripts.OnDeploy = cloneScriptSpec(def.Scripts.OnDeploy)
	out.Scripts.OnUndeploy = cloneScriptSpec(def.Scripts.OnUndeploy)
	return out
}

func cloneScriptSpec(s *flows.ScriptSpec) *flows.ScriptSpec {
	if s == nil {
		return nil
	}
	cp := *s
	return &cp
}

func cloneEdgeScriptSteps(steps []flows.EdgeScriptStep) []flows.EdgeScriptStep {
	if len(steps) == 0 {
		return nil
	}
	out := make([]flows.EdgeScriptStep, len(steps))
	for i, s := range steps {
		cp := s
		if s.Enabled != nil {
			b := *s.Enabled
			cp.Enabled = &b
		}
		out[i] = cp
	}
	return out
}

func extractDefScripts(def *flows.Definition, files map[string]string, ext string) {
	extractOne := func(name string, sp *flows.ScriptSpec) {
		if sp == nil || strings.TrimSpace(sp.Script) == "" {
			return
		}
		rel := "scripts/" + name + ext
		files[rel] = sp.Script
		sp.Script = "file://" + rel
	}
	extractOne("preprocess", def.Scripts.Preprocess)
	extractOne("postprocess", def.Scripts.Postprocess)
	extractOne("on_deploy", def.Scripts.OnDeploy)
	extractOne("on_undeploy", def.Scripts.OnUndeploy)
	keys := make([]int, 0, len(def.Nodes))
	for i := range def.Nodes {
		keys = append(keys, i)
	}
	sort.Ints(keys)
	for _, i := range keys {
		n := &def.Nodes[i]
		extractOne(n.ID+"_filter", n.Filter)
		extractOne(n.ID+"_transformer", n.Transformer)
		extractOne(n.ID+"_response_transformer", n.ResponseTransformer)
	}
	for i := range def.Edges {
		e := &def.Edges[i]
		extractOne("edge_"+e.From+"_"+e.To+"_filter", e.Filter)
		extractOne("edge_"+e.From+"_"+e.To+"_transformer", e.Transformer)
		for j := range e.Filters {
			sp := e.Filters[j].ToScriptSpec()
			extractOne(fmt.Sprintf("edge_%s_%s_filter_%d", e.From, e.To, j), &sp)
			e.Filters[j].Script = sp.Script
		}
		for j := range e.Transformers {
			sp := e.Transformers[j].ToScriptSpec()
			extractOne(fmt.Sprintf("edge_%s_%s_transformer_%d", e.From, e.To, j), &sp)
			e.Transformers[j].Script = sp.Script
		}
	}
}

func parsePort(s string, def int) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n <= 0 {
		return def
	}
	return n
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return ""
}

func defaultName(v, fallback string) string {
	if t := strings.TrimSpace(v); t != "" {
		return t
	}
	return fallback
}

func andOp(lang string) string {
	if lang == "js" {
		return "&&"
	}
	return "and"
}

func orOp(lang string) string {
	if lang == "js" {
		return "||"
	}
	return "or"
}

func formatCommentBlock(lang, text string) string {
	prefix := "// "
	if lang == "lua" {
		prefix = "-- "
	}
	return indentComments(text, prefix)
}

func indentComments(text, prefix string) string {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for i := range lines {
		lines[i] = prefix + lines[i]
	}
	return strings.Join(lines, "\n")
}

func indentCode(text, indent string) string {
	if strings.TrimSpace(text) == "" {
		return ""
	}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for i := range lines {
		if lines[i] != "" {
			lines[i] = indent + lines[i]
		}
	}
	return strings.Join(lines, "\n")
}

func wrapInlineRule(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "return ") {
		s = strings.TrimSuffix(strings.TrimPrefix(s, "return "), ";")
	}
	return s
}
