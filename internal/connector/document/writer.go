// SPDX-License-Identifier: MPL-2.0

// Package document implements a zero-dependency Mirth-style Document Writer
// destination connector producing PDF 1.4, RTF, or HTML output written
// atomically via internal/vfs and/or returned as attachment bytes.
package document

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"regexp"
	"strings"
	"unicode/utf8"

	jclk "github.com/pjlammertyn/joy-connect/internal/clock"
	fileconn "github.com/pjlammertyn/joy-connect/internal/connector/file"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/vfs"
)

var htmlTagRe = regexp.MustCompile(`<[^>]*>`)

// Config configures a Document Writer destination connector.
type Config struct {
	VFS              vfs.Config `json:"vfs"`
	Output           string     `json:"output,omitempty"` // file (default) | attachment | both
	Directory        string     `json:"directory,omitempty"`
	FilenameTemplate string     `json:"filename_template,omitempty"`
	DocumentType     string     `json:"document_type,omitempty"` // pdf (default) | rtf | html
	PageSize         string     `json:"page_size,omitempty"`     // Letter (default) | A4 | Legal
	HTMLTemplate     string     `json:"html_template,omitempty"`
	CreateDirs       *bool      `json:"create_dirs,omitempty"`
}

// ParseConfig decodes raw node JSON properties into Config with defaults.
func ParseConfig(raw json.RawMessage) (Config, error) {
	var cfg Config
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return Config{}, errs.Wrap(errs.KindValidation, "document.invalid_config", "decode document-writer config", err)
		}
		var legacy struct {
			Scheme string `json:"scheme"`
		}
		if json.Unmarshal(raw, &legacy) == nil && cfg.VFS.Scheme == "" && legacy.Scheme != "" {
			cfg.VFS.Scheme = legacy.Scheme
		}
	}
	if cfg.VFS.Scheme == "" {
		cfg.VFS.Scheme = "local"
	}
	cfg.Output = strings.ToLower(strings.TrimSpace(cfg.Output))
	if cfg.Output == "" {
		cfg.Output = "file"
	}
	switch cfg.Output {
	case "file", "attachment", "both":
	default:
		return Config{}, errs.New(errs.KindValidation, "document.invalid_output", fmt.Sprintf("unsupported output mode %q", cfg.Output))
	}
	cfg.DocumentType = strings.ToLower(strings.TrimSpace(cfg.DocumentType))
	if cfg.DocumentType == "" {
		cfg.DocumentType = "pdf"
	}
	switch cfg.DocumentType {
	case "pdf", "rtf", "html":
	default:
		return Config{}, errs.New(errs.KindValidation, "document.invalid_type", fmt.Sprintf("unsupported document_type %q", cfg.DocumentType))
	}
	if strings.TrimSpace(cfg.PageSize) == "" {
		cfg.PageSize = "Letter"
	}
	if strings.TrimSpace(cfg.FilenameTemplate) == "" {
		cfg.FilenameTemplate = "{message_id}_{ts}.{ext}"
	}
	if cfg.HTMLTemplate == "" {
		cfg.HTMLTemplate = "${message.toString()}"
	}
	return cfg, nil
}

// Writer renders documents and optionally persists them via a confined fileconn.Writer.
type Writer struct {
	cfg        Config
	fileWriter *fileconn.Writer
}

// NewWriter constructs a Document Writer. fsys may be nil when Output == "attachment".
func NewWriter(fsys vfs.FS, clk jclk.Clock, cfg Config) (*Writer, error) {
	if cfg.Output == "" {
		cfg.Output = "file"
	}
	if cfg.DocumentType == "" {
		cfg.DocumentType = "pdf"
	}
	if cfg.PageSize == "" {
		cfg.PageSize = "Letter"
	}
	if cfg.FilenameTemplate == "" {
		cfg.FilenameTemplate = "{message_id}_{ts}.{ext}"
	}
	if cfg.HTMLTemplate == "" {
		cfg.HTMLTemplate = "${message.toString()}"
	}
	var fw *fileconn.Writer
	if cfg.Output == "file" || cfg.Output == "both" {
		if fsys == nil {
			return nil, errs.New(errs.KindValidation, "document.nil_vfs", "VFS filesystem is required when output is file or both")
		}
		var err error
		fw, err = fileconn.NewWriter(fsys, clk, nil, fileconn.DestConfig{
			VFS:              cfg.VFS,
			Directory:        cfg.Directory,
			FilenameTemplate: cfg.FilenameTemplate,
			WriteMode:        fileconn.WriteOverwrite,
			CreateDirs:       cfg.CreateDirs,
			DefaultExt:       cfg.DocumentType,
		})
		if err != nil {
			return nil, err
		}
	}
	return &Writer{cfg: cfg, fileWriter: fw}, nil
}

// Write renders payload into PDF/RTF/HTML, writes to VFS if configured, and returns
// (docBytes, writtenPath, retryable, err). docBytes is populated for "attachment" or "both".
func (w *Writer) Write(ctx context.Context, payload []byte, vars map[string]string) ([]byte, string, bool, error) {
	renderedHTML := renderHTMLTemplate(w.cfg.HTMLTemplate, string(payload), vars)
	var docBytes []byte
	switch w.cfg.DocumentType {
	case "html":
		docBytes = []byte(renderedHTML)
	case "rtf":
		docBytes = renderRTF(htmlToPlainLines(renderedHTML))
	default:
		docBytes = renderMinimalPDF(htmlToPlainLines(renderedHTML), w.cfg.PageSize)
	}

	var writtenPath string
	if w.fileWriter != nil {
		extVars := make(map[string]string, len(vars)+1)
		for k, v := range vars {
			extVars[k] = v
		}
		extVars["ext"] = w.cfg.DocumentType
		var (
			retryable bool
			err       error
		)
		writtenPath, retryable, err = w.fileWriter.Write(ctx, docBytes, extVars)
		if err != nil {
			return nil, "", retryable, err
		}
	}

	if w.cfg.Output == "file" {
		return nil, writtenPath, false, nil
	}
	return docBytes, writtenPath, false, nil
}

func renderHTMLTemplate(tpl, encoded string, vars map[string]string) string {
	esc := html.EscapeString(encoded)
	r := strings.NewReplacer(
		"${message.toString()}", esc,
		"${message_id}", html.EscapeString(vars["message_id"]),
		"${flow_id}", html.EscapeString(vars["flow_id"]),
		"${node_id}", html.EscapeString(vars["node_id"]),
	)
	out := r.Replace(tpl)
	if !strings.Contains(strings.ToLower(out), "<html") {
		return "<!doctype html><html><body><pre>" + out + "</pre></body></html>"
	}
	return out
}

func htmlToPlainLines(s string) []string {
	withBreaks := strings.NewReplacer(
		"<br>", "\n", "<br/>", "\n", "<br />", "\n",
		"</p>", "\n", "</div>", "\n", "</tr>", "\n",
		"</h1>", "\n", "</h2>", "\n", "</h3>", "\n",
		"</li>", "\n",
	).Replace(s)
	stripped := htmlTagRe.ReplaceAllString(withBreaks, "")
	unescaped := html.UnescapeString(stripped)
	unescaped = strings.ReplaceAll(unescaped, "\r\n", "\n")
	unescaped = strings.ReplaceAll(unescaped, "\r", "\n")
	return strings.Split(unescaped, "\n")
}

func renderRTF(lines []string) []byte {
	var b strings.Builder
	b.WriteString(`{\rtf1\ansi\deff0{\fonttbl{\f0 Helvetica;}}\f0\fs22 `)
	for i, line := range lines {
		if i > 0 {
			b.WriteString(`\par `)
		}
		for _, r := range line {
			switch r {
			case '\\', '{', '}':
				b.WriteByte('\\')
				b.WriteRune(r)
			case '\t':
				b.WriteString(`\tab `)
			default:
				if r >= 32 && r <= 126 {
					b.WriteRune(r)
				} else if r > 126 && r <= 65535 {
					u := int(r)
					if u > 32767 {
						u -= 65536
					}
					fmt.Fprintf(&b, `\u%d?`, u)
				} else if r > 65535 {
					b.WriteByte('?')
				}
			}
		}
	}
	b.WriteByte('}')
	return []byte(b.String())
}

func pageMediaBox(size string) (int, int) {
	switch strings.ToLower(strings.TrimSpace(size)) {
	case "a4":
		return 595, 842
	case "legal":
		return 612, 1008
	default: // Letter
		return 612, 792
	}
}

func wrapLines(lines []string, maxCols int) []string {
	var out []string
	for _, line := range lines {
		if utf8.RuneCountInString(line) <= maxCols {
			out = append(out, line)
			continue
		}
		runes := []rune(line)
		for len(runes) > maxCols {
			out = append(out, string(runes[:maxCols]))
			runes = runes[maxCols:]
		}
		out = append(out, string(runes))
	}
	if len(out) == 0 {
		out = []string{""}
	}
	return out
}

func escapePDFString(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '\\', '(', ')':
			b.WriteByte('\\')
			b.WriteRune(r)
		default:
			if r >= 32 && r <= 126 {
				b.WriteRune(r)
			} else {
				b.WriteByte('?')
			}
		}
	}
	return b.String()
}

func renderMinimalPDF(lines []string, pageSize string) []byte {
	w, h := pageMediaBox(pageSize)
	const (
		marginX    = 40
		marginTop  = 50
		fontSize   = 10
		lineHeight = 14
	)
	maxCols := max(20, (w-2*marginX)/6)
	linesPerPage := max(1, (h-2*marginTop)/lineHeight)
	wrapped := wrapLines(lines, maxCols)

	var pages [][]string
	for i := 0; i < len(wrapped); i += linesPerPage {
		end := min(len(wrapped), i+linesPerPage)
		pages = append(pages, wrapped[i:end])
	}

	// Object IDs: 1=Catalog, 2=Pages, 3=Font, then per page: contentObj, pageObj.
	type pdfObj struct {
		body string
	}
	objs := make([]pdfObj, 0, 3+2*len(pages))
	objs = append(objs, pdfObj{}) // 1: Catalog (filled below)
	objs = append(objs, pdfObj{}) // 2: Pages (filled below)
	objs = append(objs, pdfObj{body: "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"})

	pageRefs := make([]string, 0, len(pages))
	for _, pg := range pages {
		var stream bytes.Buffer
		fmt.Fprintf(&stream, "BT /F1 %d Tf %d %d Td %d TL\n", fontSize, marginX, h-marginTop, lineHeight)
		for i, line := range pg {
			if i > 0 {
				stream.WriteString("T* ")
			}
			fmt.Fprintf(&stream, "(%s) Tj\n", escapePDFString(line))
		}
		stream.WriteString("ET\n")
		contentID := len(objs) + 1
		objs = append(objs, pdfObj{
			body: fmt.Sprintf("<< /Length %d >>\nstream\n%sendstream", stream.Len(), stream.String()),
		})
		pageID := len(objs) + 1
		objs = append(objs, pdfObj{
			body: fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %d %d] /Resources << /Font << /F1 3 0 R >> >> /Contents %d 0 R >>", w, h, contentID),
		})
		pageRefs = append(pageRefs, fmt.Sprintf("%d 0 R", pageID))
	}

	objs[0] = pdfObj{body: "<< /Type /Catalog /Pages 2 0 R >>"}
	objs[1] = pdfObj{body: fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(pageRefs, " "), len(pages))}

	var out bytes.Buffer
	out.WriteString("%PDF-1.4\n")
	offsets := make([]int, len(objs)+1)
	for i, obj := range objs {
		offsets[i+1] = out.Len()
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", i+1, obj.body)
	}
	xrefOffset := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", len(objs)+1)
	for i := 1; i <= len(objs); i++ {
		fmt.Fprintf(&out, "%010d 00000 n \n", offsets[i])
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(objs)+1, xrefOffset)
	return out.Bytes()
}
