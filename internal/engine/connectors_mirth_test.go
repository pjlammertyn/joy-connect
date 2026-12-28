// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/livestore"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestEngineNewMirthConnectorsDispatch(t *testing.T) {
	ctx, fs, ls, _ := setupEngineEnv(t)

	// Prepare SQLite target for db-writer.
	dbPath := filepath.Join(t.TempDir(), "out.db")
	sqldb, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	defer func() { _ = sqldb.Close() }()
	if _, err := sqldb.Exec(`CREATE TABLE events (id INTEGER PRIMARY KEY AUTOINCREMENT, mrn TEXT, msg_id TEXT)`); err != nil {
		t.Fatalf("create table: %v", err)
	}

	// Capture SMTP DATA payload over net.Pipe.
	var mu sync.Mutex
	var smtpCaptured string
	smtpDone := make(chan struct{})
	smtpDialer := func(_ context.Context, _ string) (net.Conn, error) {
		cConn, sConn := net.Pipe()
		go func() {
			defer close(smtpDone)
			defer func() { _ = sConn.Close() }()
			rw := bufio.NewReadWriter(bufio.NewReader(sConn), bufio.NewWriter(sConn))
			_, _ = rw.WriteString("220 mock ESMTP\r\n")
			_ = rw.Flush()
			inData := false
			var buf strings.Builder
			for {
				line, rerr := rw.ReadString('\n')
				if rerr != nil {
					return
				}
				if inData {
					if strings.TrimRight(line, "\r\n") == "." {
						mu.Lock()
						smtpCaptured = buf.String()
						mu.Unlock()
						inData = false
						_, _ = rw.WriteString("250 OK\r\n")
						_ = rw.Flush()
						continue
					}
					buf.WriteString(line)
					continue
				}
				up := strings.ToUpper(strings.TrimSpace(line))
				switch {
				case strings.HasPrefix(up, "EHLO"), strings.HasPrefix(up, "HELO"):
					_, _ = rw.WriteString("250 mock\r\n")
				case up == "DATA":
					inData = true
					_, _ = rw.WriteString("354 go\r\n")
				case up == "QUIT":
					_, _ = rw.WriteString("221 bye\r\n")
					_ = rw.Flush()
					return
				default:
					_, _ = rw.WriteString("250 OK\r\n")
				}
				_ = rw.Flush()
			}
		}()
		return cConn, nil
	}

	// Capture SOAP request through custom HTTPTransport (no network socket needed).
	var soapAction, soapBody string
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		raw, _ := io.ReadAll(req.Body)
		mu.Lock()
		soapAction = req.Header.Get("SOAPAction")
		soapBody = string(raw)
		mu.Unlock()
		respXML := `<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><Result>OK</Result></soapenv:Body></soapenv:Envelope>`
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"text/xml; charset=utf-8"}},
			Body:       io.NopCloser(strings.NewReader(respXML)),
		}, nil
	})

	mgr, err := NewManager(Options{
		Flows:         fs,
		Live:          ls,
		SMTPDialer:    smtpDialer,
		HTTPTransport: rt,
		SecretResolver: func(_ context.Context, name string) (string, error) {
			return "tok-" + name, nil
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer func() { _ = mgr.Shutdown(context.Background()) }()

	dbProps, _ := json.Marshal(map[string]any{
		"driver":   "sqlite",
		"database": dbPath,
		"sql":      "INSERT INTO events (mrn, msg_id) VALUES (:mrn, :message_id)",
	})
	smtpProps, _ := json.Marshal(map[string]any{
		"host":       "mock.local",
		"port":       587,
		"encryption": "starttls",
		"use_auth":   false,
		"from":       "noreply@example.org",
		"to":         "ops@example.org",
		"subject":    "New Event ${message_id}",
	})
	docProps, _ := json.Marshal(map[string]any{
		"output":        "attachment",
		"document_type": "pdf",
		"page_size":     "A4",
		"html_template": "<p>${message.toString()}</p>",
	})
	soapProps, _ := json.Marshal(map[string]any{
		"url":          "https://soap.example.org/ws",
		"soap_version": "1.1",
		"soap_action":  "urn:SubmitEvent",
		"auth_type":    "ws_security",
		"username":     "svc",
		"password_ref": "${secret:ws_pw}",
	})

	fl, err := fs.Create(ctx, flows.CreateInput{
		Name:    "mirth-connectors-flow",
		Enabled: true,
		Definition: flows.Definition{
			Storage: flows.StorageConfig{Preset: flows.PresetDevelopment},
			Nodes: []flows.Node{
				{ID: "in1", Kind: flows.NodeInput, Type: "http-listener", InboundType: "json"},
				{ID: "db1", Kind: flows.NodeOutput, Type: "db-writer", OutboundType: "json", Properties: dbProps, Queue: &flows.QueueConfig{Mode: "never"}},
				{ID: "smtp1", Kind: flows.NodeOutput, Type: "smtp-sender", OutboundType: "json", Properties: smtpProps, Queue: &flows.QueueConfig{Mode: "never"}},
				{ID: "doc1", Kind: flows.NodeOutput, Type: "document-writer", OutboundType: "json", Properties: docProps, Queue: &flows.QueueConfig{Mode: "never"}},
				{ID: "soap1", Kind: flows.NodeOutput, Type: "soap-sender", OutboundType: "json", Properties: soapProps, Queue: &flows.QueueConfig{Mode: "never"}},
			},
			Edges: []flows.Edge{
				{From: "in1", To: "db1", Priority: 1},
				{From: "in1", To: "smtp1", Priority: 2},
				{From: "in1", To: "doc1", Priority: 3},
				{From: "in1", To: "soap1", Priority: 4},
			},
		},
	})
	if err != nil {
		t.Fatalf("flows.Create: %v", err)
	}
	if _, err := mgr.StartFlow(ctx, fl.ID); err != nil {
		t.Fatalf("StartFlow: %v", err)
	}

	res, err := mgr.SubmitMessage(ctx, fl.ID, "in1", []byte(`{"mrn":"M777"}`), nil)
	if err != nil || !res.Accepted {
		t.Fatalf("SubmitMessage: res=%+v err=%v", res, err)
	}
	<-smtpDone

	var mrn string
	if err := sqldb.QueryRow(`SELECT mrn FROM events LIMIT 1`).Scan(&mrn); err != nil || mrn != "M777" {
		t.Fatalf("db-writer row mismatch: mrn=%q err=%v", mrn, err)
	}
	mu.Lock()
	gotSMTP, gotAction, gotSOAP := smtpCaptured, soapAction, soapBody
	mu.Unlock()
	if !strings.Contains(gotSMTP, `"mrn":"M777"`) {
		t.Fatalf("smtp-sender payload missing: %s", gotSMTP)
	}
	if gotAction != `"urn:SubmitEvent"` || !strings.Contains(gotSOAP, "wsse:Security") {
		t.Fatalf("soap-sender headers/body unexpected: action=%q body=%s", gotAction, gotSOAP)
	}

	det, err := ls.GetMessageDetail(ctx, fl.ID, res.MessageID, true)
	if err != nil {
		t.Fatalf("GetMessageDetail: %v", err)
	}
	sawPDF := false
	for _, nd := range det.Nodes {
		if nd.NodeID == "doc1" {
			if nd.Status != livestore.StatusSent {
				t.Fatalf("doc1 status = %q, want SENT (%s)", nd.Status, nd.ErrorText)
			}
			if c, ok := nd.Content[livestore.StageResponse]; ok && strings.HasPrefix(c.Payload, "%PDF-1.4") {
				sawPDF = true
			}
		}
	}
	if !sawPDF {
		t.Fatalf("expected document-writer PDF response stage")
	}
}

func TestEngineEdgePriorityAndFailMessage(t *testing.T) {
	ctx, fs, ls, _ := setupEngineEnv(t)
	var mu sync.Mutex
	var order []string
	mgr, err := NewManager(Options{
		Flows: fs,
		Live:  ls,
		MemorySend: func(_ context.Context, _ string, nodeID string, _ []byte) ([]byte, bool, error) {
			mu.Lock()
			order = append(order, nodeID)
			mu.Unlock()
			return []byte("OK"), false, nil
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer func() { _ = mgr.Shutdown(context.Background()) }()

	// Priority ordering: out_first (priority 1) must execute before out_second (priority 2) despite edge slice order.
	fOrder, err := fs.Create(ctx, flows.CreateInput{
		Name:    "edge-priority-flow",
		Enabled: true,
		Definition: flows.Definition{
			Storage: flows.StorageConfig{Preset: flows.PresetDevelopment},
			Nodes: []flows.Node{
				{ID: "in1", Kind: flows.NodeInput, Type: "memory", InboundType: "raw"},
				{ID: "out_second", Kind: flows.NodeOutput, Type: "memory", OutboundType: "raw", Queue: &flows.QueueConfig{Mode: "never"}},
				{ID: "out_first", Kind: flows.NodeOutput, Type: "memory", OutboundType: "raw", Queue: &flows.QueueConfig{Mode: "never"}},
			},
			Edges: []flows.Edge{
				{From: "in1", To: "out_second", Priority: 2},
				{From: "in1", To: "out_first", Priority: 1, WaitForPrevious: false},
			},
		},
	})
	if err != nil {
		t.Fatalf("Create priority flow: %v", err)
	}
	if _, err := mgr.StartFlow(ctx, fOrder.ID); err != nil {
		t.Fatalf("StartFlow priority: %v", err)
	}
	if _, err := mgr.SubmitMessage(ctx, fOrder.ID, "in1", []byte("hi"), nil); err != nil {
		t.Fatalf("SubmitMessage priority: %v", err)
	}
	mu.Lock()
	gotOrder := append([]string(nil), order...)
	mu.Unlock()
	if len(gotOrder) != 2 || gotOrder[0] != "out_first" || gotOrder[1] != "out_second" {
		t.Fatalf("expected [out_first out_second], got %v", gotOrder)
	}

	// ErrorAction=fail_message must abort sibling output delivery.
	mu.Lock()
	order = nil
	mu.Unlock()
	fFail, err := fs.Create(ctx, flows.CreateInput{
		Name:    "edge-fail-message-flow",
		Enabled: true,
		Definition: flows.Definition{
			Storage: flows.StorageConfig{Preset: flows.PresetDevelopment},
			Nodes: []flows.Node{
				{ID: "in1", Kind: flows.NodeInput, Type: "memory", InboundType: "raw"},
				{ID: "out_bad", Kind: flows.NodeOutput, Type: "memory", OutboundType: "raw", Queue: &flows.QueueConfig{Mode: "never"}},
				{ID: "out_sibling", Kind: flows.NodeOutput, Type: "memory", OutboundType: "raw", Queue: &flows.QueueConfig{Mode: "never"}},
			},
			Edges: []flows.Edge{
				{
					From:        "in1",
					To:          "out_bad",
					Priority:    1,
					ErrorAction: "fail_message",
					Filter:      &flows.ScriptSpec{Script: `function filter(msg, ctx) error("boom") end`},
				},
				{From: "in1", To: "out_sibling", Priority: 2},
			},
		},
	})
	if err != nil {
		t.Fatalf("Create fail flow: %v", err)
	}
	if _, err := mgr.StartFlow(ctx, fFail.ID); err != nil {
		t.Fatalf("StartFlow fail: %v", err)
	}
	res, err := mgr.SubmitMessage(ctx, fFail.ID, "in1", []byte("hi"), nil)
	if err == nil || res.Accepted {
		t.Fatalf("expected fail_message error, got res=%+v err=%v", res, err)
	}
	mu.Lock()
	abortedOrder := append([]string(nil), order...)
	mu.Unlock()
	if len(abortedOrder) != 0 {
		t.Fatalf("expected sibling outputs aborted, got %v", abortedOrder)
	}
}
