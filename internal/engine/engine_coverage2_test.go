// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/flows"
)

func generateTestCertPEM(t *testing.T) (certFile, keyFile string, certPEM, keyPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	kBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kBytes})

	dir := t.TempDir()
	certFile = filepath.Join(dir, "cert.pem")
	keyFile = filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile, certPEM, keyPEM
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestParseAllowPeersAndPinSHA256AndHelpers(t *testing.T) {
	// parseAllowPeers
	if got, err := parseAllowPeers(nil); err != nil || got != nil {
		t.Fatalf("nil: got=%v err=%v", got, err)
	}
	if got, err := parseAllowPeers("  "); err != nil || got != nil {
		t.Fatalf("blank: got=%v err=%v", got, err)
	}
	peers, err := parseAllowPeers("cn=hl7.local, san=app.local, sha256=deadbeef, ")
	if err != nil || len(peers) != 3 || peers[0].CN != "hl7.local" || peers[1].SAN != "app.local" || peers[2].SHA256 != "deadbeef" {
		t.Fatalf("string peers: %+v err=%v", peers, err)
	}
	if _, err := parseAllowPeers("noequals"); err == nil {
		t.Fatal("expected error for missing =")
	}
	if _, err := parseAllowPeers("badkey=foo"); err == nil {
		t.Fatal("expected error for unknown matcher key")
	}
	peersAny, err := parseAllowPeers([]any{
		map[string]any{"cn": "a", "san": "b", "sha256": "c"},
	})
	if err != nil || len(peersAny) != 1 || peersAny[0].CN != "a" {
		t.Fatalf("slice peers: %+v err=%v", peersAny, err)
	}
	if _, err := parseAllowPeers([]any{"not-obj"}); err == nil {
		t.Fatal("expected error for non-object item")
	}
	if _, err := parseAllowPeers([]any{map[string]any{}}); err == nil {
		t.Fatal("expected error for empty matcher object")
	}
	if _, err := parseAllowPeers(123); err == nil {
		t.Fatal("expected error for invalid type")
	}

	// parsePinSHA256
	if got := parsePinSHA256(nil); got != nil {
		t.Fatalf("nil pins: %v", got)
	}
	if got := parsePinSHA256("   "); got != nil {
		t.Fatalf("blank pins: %v", got)
	}
	if got := parsePinSHA256("aa, bb , "); len(got) != 2 || got[0] != "aa" || got[1] != "bb" {
		t.Fatalf("string pins: %v", got)
	}
	if got := parsePinSHA256([]any{"cc", " ", 42, "dd"}); len(got) != 2 || got[0] != "cc" || got[1] != "dd" {
		t.Fatalf("slice pins: %v", got)
	}
	if got := parsePinSHA256(99); got != nil {
		t.Fatalf("default pins: %v", got)
	}

	// parseKVConfig
	if got := parseKVConfig(nil); got != nil {
		t.Fatalf("nil kv: %v", got)
	}
	kvMap := parseKVConfig(map[string]any{"X-A": "1", " ": "skip"})
	if kvMap["X-A"] != "1" || len(kvMap) != 1 {
		t.Fatalf("map kv: %v", kvMap)
	}
	kvStr := parseKVConfig("X-One: 1\r\n\nX-Two = 2\nno-delim\n: emptykey")
	if kvStr["X-One"] != "1" || kvStr["X-Two"] != "2" || len(kvStr) != 2 {
		t.Fatalf("string kv: %v", kvStr)
	}

	// parseIntCSV
	if got := parseIntCSV("  "); got != nil {
		t.Fatalf("blank csv: %v", got)
	}
	if got := parseIntCSV("200, 201, -1, bad, 0, 202"); len(got) != 3 || got[0] != 200 || got[2] != 202 {
		t.Fatalf("csv: %v", got)
	}

	// appendQueryParams
	if got := appendQueryParams("https://example.com/a", nil); got != "https://example.com/a" {
		t.Fatalf("empty params: %q", got)
	}
	if got := appendQueryParams("://bad-url", map[string]string{"k": "v"}); got != "://bad-url" {
		t.Fatalf("bad url: %q", got)
	}
	if got := appendQueryParams("https://example.com/a?x=1", map[string]string{"k": "v"}); !strings.Contains(got, "k=v") || !strings.Contains(got, "x=1") {
		t.Fatalf("merged params: %q", got)
	}

	// decodeSegmentDelimiter
	for in, want := range map[string]string{
		"":     "\r",
		`\r`:   "\r",
		"\r":   "\r",
		`\n`:   "\n",
		"\n":   "\n",
		`\r\n`: "\r\n",
		"\r\n": "\r\n",
		"|":    "|",
	} {
		if got := decodeSegmentDelimiter(in); got != want {
			t.Fatalf("decodeSegmentDelimiter(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestLoadStdServerTLSAndHTTPAndSOAPListeners(t *testing.T) {
	ctx, flStore, liveStore, clk := setupEngineEnv(t)
	certFile, keyFile, _, _ := generateTestCertPEM(t)

	mgr, err := NewManager(Options{
		Flows: flStore,
		Live:  liveStore,
		Clock: clk,
		MemorySend: func(ctx context.Context, flowID, nodeID string, payload []byte) ([]byte, bool, error) {
			return []byte("OK"), false, nil
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Shutdown(ctx) })

	// loadStdServerTLS nil / disabled / empty / valid TLS 1.3 + require client CA / missing files / bad PEM
	if cfg, err := mgr.loadStdServerTLS(ctx, nil); err != nil || cfg != nil {
		t.Fatalf("nil tls: cfg=%v err=%v", cfg, err)
	}
	off := false
	if cfg, err := mgr.loadStdServerTLS(ctx, &mllpServerTLSProps{Enabled: &off}); err != nil || cfg != nil {
		t.Fatalf("disabled tls: cfg=%v err=%v", cfg, err)
	}
	if cfg, err := mgr.loadStdServerTLS(ctx, &mllpServerTLSProps{}); err != nil || cfg != nil {
		t.Fatalf("empty tls: cfg=%v err=%v", cfg, err)
	}
	on := true
	tlsCfg, err := mgr.loadStdServerTLS(ctx, &mllpServerTLSProps{
		Enabled:      &on,
		CertFile:     certFile,
		KeyFile:      keyFile,
		MinVersion:   "1.3",
		ClientAuth:   "require",
		ClientCAFile: certFile,
	})
	if err != nil || tlsCfg == nil || tlsCfg.ClientCAs == nil {
		t.Fatalf("valid mTLS: cfg=%v err=%v", tlsCfg, err)
	}
	if _, err := mgr.loadStdServerTLS(ctx, &mllpServerTLSProps{Enabled: &on, CertFile: certFile, KeyFile: keyFile, ClientAuth: "request"}); err != nil {
		t.Fatalf("request client auth: %v", err)
	}
	if _, err := mgr.loadStdServerTLS(ctx, &mllpServerTLSProps{Enabled: &on, CertFile: filepath.Join(t.TempDir(), "missing.pem"), KeyFile: keyFile}); err == nil {
		t.Fatal("expected missing cert error")
	}
	if _, err := mgr.loadStdServerTLS(ctx, &mllpServerTLSProps{Enabled: &on, CertFile: certFile, KeyFile: filepath.Join(t.TempDir(), "missing.key")}); err == nil {
		t.Fatal("expected missing key error")
	}
	badCA := filepath.Join(t.TempDir(), "badca.pem")
	_ = os.WriteFile(badCA, []byte("not a pem"), 0o600)
	if _, err := mgr.loadStdServerTLS(ctx, &mllpServerTLSProps{Enabled: &on, CertFile: certFile, KeyFile: keyFile, ClientAuth: "require", ClientCAFile: badCA}); err == nil {
		t.Fatal("expected bad CA pem error")
	}
	if _, err := mgr.loadStdServerTLS(ctx, &mllpServerTLSProps{Enabled: &on, CertFile: badCA, KeyFile: badCA}); err == nil {
		t.Fatal("expected bad keypair error")
	}

	// Start HTTP listener + SOAP listener flow on real loopback ephemeral ports
	httpPort := freeTCPPort(t)
	soapPort := freeTCPPort(t)
	httpProps, _ := json.Marshal(map[string]any{
		"listen_address":        "127.0.0.1",
		"port":                  httpPort,
		"base_path":             "ingest",
		"allowed_methods":       "POST, PUT",
		"response_status_code":  202,
		"response_content_type": "application/json",
		"receive_timeout_ms":    5000,
	})
	soapProps, _ := json.Marshal(map[string]any{
		"listen_address": "127.0.0.1",
		"port":           soapPort,
		"base_path":      "soap",
		"wsdl_document":  "<definitions/>",
	})
	fl, err := flStore.Create(ctx, flows.CreateInput{
		Name:    "http-soap-cov",
		Enabled: true,
		ActorID: "test",
		Definition: flows.Definition{
			Storage: flows.StorageConfig{Preset: flows.PresetProduction},
			Nodes: []flows.Node{
				{ID: "in_http", Name: "HTTP In", Kind: flows.NodeInput, Type: "http-listener", InboundType: "json", OutboundType: "json", Properties: httpProps},
				{ID: "in_soap", Name: "SOAP In", Kind: flows.NodeInput, Type: "soap-listener", InboundType: "xml", OutboundType: "xml", Properties: soapProps},
				{ID: "out1", Name: "Out", Kind: flows.NodeOutput, Type: "memory", InboundType: "json", OutboundType: "json"},
			},
			Edges: []flows.Edge{
				{From: "in_http", To: "out1"},
				{From: "in_soap", To: "out1"},
			},
		},
	})
	if err != nil {
		t.Fatalf("create flow: %v", err)
	}
	if _, err := mgr.DeployFlow(ctx, fl.ID); err != nil {
		t.Fatalf("DeployFlow: %v", err)
	}
	if _, err := mgr.StartFlow(ctx, fl.ID); err != nil {
		t.Fatalf("StartFlow: %v", err)
	}

	httpURL := "http://127.0.0.1:" + itoaPort(httpPort) + "/ingest"
	resp, err := http.Post(httpURL, "application/json", bytes.NewBufferString(`{"hello":"world"}`))
	if err != nil {
		t.Fatalf("POST http_listener: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("http_listener status = %d, want 202", resp.StatusCode)
	}

	soapURL := "http://127.0.0.1:" + itoaPort(soapPort) + "/soap"
	wsdlResp, err := http.Get(soapURL + "?wsdl")
	if err != nil {
		t.Fatalf("GET soap wsdl: %v", err)
	}
	_ = wsdlResp.Body.Close()
	if wsdlResp.StatusCode != http.StatusOK {
		t.Fatalf("soap wsdl status = %d, want 200", wsdlResp.StatusCode)
	}
	soapBody := `<?xml version="1.0"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><Ping xmlns="urn:test"/></soap:Body></soap:Envelope>`
	req, _ := http.NewRequest(http.MethodPost, soapURL, strings.NewReader(soapBody))
	req.Header.Set("Content-Type", "text/xml; charset=utf-8")
	req.Header.Set("SOAPAction", `"urn:test#Ping"`)
	sResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST soap_listener: %v", err)
	}
	_ = sResp.Body.Close()
	if sResp.StatusCode != http.StatusOK {
		t.Fatalf("soap_listener status = %d, want 200", sResp.StatusCode)
	}

	// Paused flow returns 503 for HTTP listener and SOAP fault for SOAP listener.
	mgr.mu.RLock()
	df := mgr.deployed[fl.ID]
	mgr.mu.RUnlock()
	df.paused.Store(true)
	pResp, err := http.Post(httpURL, "application/json", bytes.NewBufferString(`{"paused":true}`))
	if err != nil {
		t.Fatalf("POST paused http_listener: %v", err)
	}
	_ = pResp.Body.Close()
	if pResp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("paused http_listener status = %d, want 503", pResp.StatusCode)
	}
	pReq, _ := http.NewRequest(http.MethodPost, soapURL, strings.NewReader(soapBody))
	pReq.Header.Set("Content-Type", "text/xml; charset=utf-8")
	pReq.Header.Set("SOAPAction", `"urn:test#Ping"`)
	psResp, err := http.DefaultClient.Do(pReq)
	if err != nil {
		t.Fatalf("POST paused soap_listener: %v", err)
	}
	_ = psResp.Body.Close()
	if psResp.StatusCode == http.StatusOK {
		t.Fatalf("expected non-200 soap fault while paused, got %d", psResp.StatusCode)
	}
	df.paused.Store(false)

	// Error branches and virtual input branches for startHTTPListenerNode & startSOAPListenerNode.
	if err := mgr.startHTTPListenerNode(ctx, df, flows.Node{ID: "hbad", Type: "http-listener", Properties: json.RawMessage(`{bad`)}); err == nil {
		t.Fatal("expected invalid json error for http-listener")
	}
	if err := mgr.startHTTPListenerNode(ctx, df, flows.Node{ID: "hvirt", Type: "http-listener"}); err != nil {
		t.Fatalf("virtual http-listener: %v", err)
	}
	if err := mgr.startHTTPListenerNode(ctx, df, flows.Node{ID: "htok", Type: "http-listener", Properties: json.RawMessage(`{"port":12345,"token_ref":"secret:missing"}`)}); err == nil {
		t.Fatal("expected missing token_ref error")
	}
	if err := mgr.startHTTPListenerNode(ctx, df, flows.Node{ID: "hpw", Type: "http-listener", Properties: json.RawMessage(`{"port":12345,"password_ref":"secret:missing"}`)}); err == nil {
		t.Fatal("expected missing password_ref error")
	}
	if err := mgr.startHTTPListenerNode(ctx, df, flows.Node{ID: "hhmac", Type: "http-listener", Properties: json.RawMessage(`{"port":12345,"hmac_secret_ref":"secret:missing"}`)}); err == nil {
		t.Fatal("expected missing hmac_secret_ref error")
	}
	if err := mgr.startSOAPListenerNode(ctx, df, flows.Node{ID: "sbad", Type: "soap-listener", Properties: json.RawMessage(`{bad`)}); err == nil {
		t.Fatal("expected invalid json error for soap-listener")
	}
	if err := mgr.startSOAPListenerNode(ctx, df, flows.Node{ID: "svirt", Type: "soap-listener"}); err != nil {
		t.Fatalf("virtual soap-listener: %v", err)
	}
	if err := mgr.startSOAPListenerNode(ctx, df, flows.Node{ID: "sws", Type: "soap-listener", Properties: json.RawMessage(`{"port":12345,"ws_security_enabled":true,"ws_username":"u","ws_password_ref":"secret:missing"}`)}); err == nil {
		t.Fatal("expected missing ws_password_ref error")
	}

	// serveHTTPNode with valid TLS enabled.
	tlsPort := freeTCPPort(t)
	if err := mgr.serveHTTPNode(ctx, df, "htls", "127.0.0.1", tlsPort, 1000, &mllpServerTLSProps{
		Enabled:  &on,
		CertFile: certFile,
		KeyFile:  keyFile,
	}, http.NotFoundHandler()); err != nil {
		t.Fatalf("serveHTTPNode TLS: %v", err)
	}
	if err := mgr.serveHTTPNode(ctx, df, "hbadtls", "127.0.0.1", freeTCPPort(t), 0, &mllpServerTLSProps{
		Enabled:  &on,
		CertFile: filepath.Join(t.TempDir(), "nope.pem"),
		KeyFile:  keyFile,
	}, http.NotFoundHandler()); err == nil {
		t.Fatal("expected serveHTTPNode TLS error")
	}

	// buildOutboundHTTPClient branches
	if _, err := mgr.buildOutboundHTTPClient(ctx, df, "n1", "http://127.0.0.1", 0, false, "", "", "", "", "", ""); err != nil {
		t.Fatalf("default client: %v", err)
	}
	if _, err := mgr.buildOutboundHTTPClient(ctx, df, "n1", "http://127.0.0.1", 500, true, "http://127.0.0.1:8080", "basic", "u", "secret:missing", "", ""); err == nil {
		t.Fatal("expected basic missing secret error")
	}
	if _, err := mgr.buildOutboundHTTPClient(ctx, df, "n1", "http://127.0.0.1", 500, false, "", "bearer", "", "", "secret:missing", ""); err == nil {
		t.Fatal("expected bearer missing secret error")
	}
	if _, err := mgr.buildOutboundHTTPClient(ctx, df, "n1", "http://127.0.0.1", 500, false, "", "api_key", "", "", "secret:missing", "X-Key"); err == nil {
		t.Fatal("expected api_key missing secret error")
	}
	if _, err := mgr.buildOutboundHTTPClient(ctx, df, "n1", "http://127.0.0.1", 500, true, "http://127.0.0.1:3128", "none", "", "", "", ""); err != nil {
		t.Fatalf("proxy client: %v", err)
	}

	// awaitOutputNode returns immediately for nonexistent message/node
	mgr.awaitOutputNode(ctx, df, 99999, "out1")
}

func itoaPort(p int) string {
	return (&net.TCPAddr{Port: p}).String()[1:]
}
