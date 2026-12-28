// SPDX-License-Identifier: MPL-2.0

package document

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/vfs"
)

func TestDocumentWriterPDFRTFHTMLAndFileOutput(t *testing.T) {
	dir := t.TempDir()
	reg := vfs.NewRegistry(nil)
	fsys, err := reg.Open(context.Background(), vfs.Config{Scheme: "local", BasePath: dir})
	if err != nil {
		t.Fatalf("open local vfs: %v", err)
	}
	defer func() { _ = fsys.Close() }()

	// PDF both (file + attachment bytes)
	rawPDF, _ := json.Marshal(map[string]any{
		"output":            "both",
		"document_type":     "pdf",
		"page_size":         "A4",
		"directory":         "docs",
		"filename_template": "report_{message_id}.{ext}",
		"html_template":     "<h1>Order ${message_id}</h1><p>${message.toString()}</p>",
	})
	cfgPDF, err := ParseConfig(rawPDF)
	if err != nil {
		t.Fatalf("ParseConfig pdf: %v", err)
	}
	wPDF, err := NewWriter(fsys, nil, cfgPDF)
	if err != nil {
		t.Fatalf("NewWriter pdf: %v", err)
	}
	pdfBytes, written, retryable, err := wPDF.Write(context.Background(), []byte("Patient (Doe) \\ OK"), map[string]string{"message_id": "7"})
	if err != nil || retryable {
		t.Fatalf("Write pdf: retryable=%v err=%v", retryable, err)
	}
	if !strings.HasPrefix(string(pdfBytes), "%PDF-1.4") || !strings.Contains(string(pdfBytes), "%%EOF") {
		t.Fatalf("invalid PDF output: %q", string(pdfBytes))
	}
	if !strings.Contains(string(pdfBytes), `Patient \(Doe\) \\ OK`) {
		t.Fatalf("PDF string escaping missing: %s", string(pdfBytes))
	}
	diskBytes, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(written)))
	if err != nil || len(diskBytes) != len(pdfBytes) {
		t.Fatalf("disk PDF mismatch: err=%v disk=%d mem=%d", err, len(diskBytes), len(pdfBytes))
	}

	// RTF attachment-only
	cfgRTF, err := ParseConfig(json.RawMessage(`{"output":"attachment","document_type":"rtf","html_template":"<p>${message.toString()}</p>"}`))
	if err != nil {
		t.Fatalf("ParseConfig rtf: %v", err)
	}
	wRTF, err := NewWriter(nil, nil, cfgRTF)
	if err != nil {
		t.Fatalf("NewWriter rtf: %v", err)
	}
	rtfBytes, _, _, err := wRTF.Write(context.Background(), []byte("Hello {World} \\ caf\u00e9"), nil)
	if err != nil {
		t.Fatalf("Write rtf: %v", err)
	}
	if !strings.HasPrefix(string(rtfBytes), `{\rtf1`) || !strings.Contains(string(rtfBytes), `\{World\}`) {
		t.Fatalf("unexpected RTF output: %s", string(rtfBytes))
	}

	// HTML attachment-only (escapes untrusted payload)
	cfgHTML, err := ParseConfig(json.RawMessage(`{"output":"attachment","document_type":"html"}`))
	if err != nil {
		t.Fatalf("ParseConfig html: %v", err)
	}
	wHTML, _ := NewWriter(nil, nil, cfgHTML)
	htmlBytes, _, _, err := wHTML.Write(context.Background(), []byte("<script>alert(1)</script>"), nil)
	if err != nil {
		t.Fatalf("Write html: %v", err)
	}
	if strings.Contains(string(htmlBytes), "<script>") || !strings.Contains(string(htmlBytes), "&lt;script&gt;") {
		t.Fatalf("HTML template did not escape payload: %s", string(htmlBytes))
	}
	if cfgHTML.HTMLTemplate != "${message.toString()}" {
		t.Fatalf("expected default html_template ${message.toString()}, got %q", cfgHTML.HTMLTemplate)
	}

	// Explicit ${message.toString()} template
	cfgToStr, err := ParseConfig(json.RawMessage(`{"output":"attachment","document_type":"html","html_template":"<div>${message.toString()}</div>"}`))
	if err != nil {
		t.Fatalf("ParseConfig html toString: %v", err)
	}
	wToStr, _ := NewWriter(nil, nil, cfgToStr)
	toStrBytes, _, _, err := wToStr.Write(context.Background(), []byte("<b>safe</b>"), nil)
	if err != nil {
		t.Fatalf("Write html toString: %v", err)
	}
	if !strings.Contains(string(toStrBytes), "<div>&lt;b&gt;safe&lt;/b&gt;</div>") {
		t.Fatalf("unexpected HTML output for toString: %s", string(toStrBytes))
	}
}
