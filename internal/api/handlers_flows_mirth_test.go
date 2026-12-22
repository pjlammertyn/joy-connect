// SPDX-License-Identifier: MPL-2.0

package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/authz"
	"github.com/pjlammertyn/joy-connect/internal/config"
)

func TestImportMirthFlowEndpoint(t *testing.T) {
	h := newEndpointHarness(t, config.AuthConfig{MFA: "optional"}, authz.PolicyConfig{})
	ctx := context.Background()

	bootTok, _, err := h.auth.EnsureBootstrapToken(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rec := h.doJSON(t, http.MethodPost, "/api/v1/auth/bootstrap", BootstrapRequest{
		SetupToken: bootTok,
		Username:   "sysadmin",
		Password:   "SysAdmin-Strong-Pass-99!",
	}, nil, "", "", nil)
	if rec.Code != http.StatusCreated && rec.Code != http.StatusOK {
		t.Fatalf("bootstrap = %d %s", rec.Code, rec.Body.String())
	}
	rec = h.doJSON(t, http.MethodPost, "/api/v1/auth/login", LoginRequest{
		Username: "sysadmin",
		Password: "SysAdmin-Strong-Pass-99!",
	}, nil, "", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("login = %d %s", rec.Code, rec.Body.String())
	}
	cookie := extractSessionCookie(rec)
	var loginOut LoginResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &loginOut)

	mirthXML := `<channel version="4.5.0">
  <id>api-mirth-1</id>
  <name>API Mirth Import</name>
  <enabled>true</enabled>
  <sourceConnector version="4.5.0">
    <metaDataId>0</metaDataId>
    <name>sourceConnector</name>
    <enabled>true</enabled>
    <transportName>TCP Listener</transportName>
    <properties class="com.mirth.connect.connectors.tcp.TcpReceiverProperties">
      <listenerConnectorProperties><port>6665</port></listenerConnectorProperties>
    </properties>
    <transformer><steps/></transformer>
    <filter><elements/></filter>
  </sourceConnector>
  <destinationConnectors>
    <connector version="4.5.0">
      <metaDataId>1</metaDataId>
      <name>Dest1</name>
      <enabled>true</enabled>
      <transportName>Unsupported Custom JMS</transportName>
      <properties class="com.example.JmsProperties"/>
      <transformer><steps/></transformer>
      <filter><elements/></filter>
    </connector>
  </destinationConnectors>
</channel>`

	postXML := func(path string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(mirthXML))
		req.Header.Set("Content-Type", "application/xml")
		req.Header.Set("X-CSRF-Token", loginOut.CSRFToken)
		req.AddCookie(cookie)
		rr := httptest.NewRecorder()
		h.handler.ServeHTTP(rr, req)
		return rr
	}

	// 1. Dry-run preview returns YAML + MigrationReport without persisting
	dryRec := postXML("/api/v1/flows/import-mirth?dry_run=true&language=js")
	if dryRec.Code != http.StatusOK {
		t.Fatalf("dry_run = %d %s", dryRec.Code, dryRec.Body.String())
	}
	var dryResp ImportMirthResponse
	if err := json.Unmarshal(dryRec.Body.Bytes(), &dryResp); err != nil {
		t.Fatal(err)
	}
	if dryResp.Flow != nil {
		t.Fatalf("expected nil Flow on dry_run, got %+v", dryResp.Flow)
	}
	if !strings.Contains(dryResp.YAML, "kind: Flow") || dryResp.Report.TargetLanguage != "js" {
		t.Fatalf("unexpected dryResp = %+v", dryResp)
	}

	// 2. Persist import creates flow revision 1 (201)
	createRec := postXML("/api/v1/flows/import-mirth?language=js")
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", createRec.Code, createRec.Body.String())
	}
	var createResp ImportMirthResponse
	_ = json.Unmarshal(createRec.Body.Bytes(), &createResp)
	if createResp.Flow == nil || createResp.Flow.Revision != 1 {
		t.Fatalf("expected Flow rev 1, got %+v", createResp.Flow)
	}

	// 3. Upsert updates existing flow to revision 2 (200)
	updRec := postXML("/api/v1/flows/import-mirth?mode=upsert&language=lua")
	if updRec.Code != http.StatusOK {
		t.Fatalf("upsert = %d %s", updRec.Code, updRec.Body.String())
	}
	var updResp ImportMirthResponse
	_ = json.Unmarshal(updRec.Body.Bytes(), &updResp)
	if updResp.Flow == nil || updResp.Flow.Revision != 2 {
		t.Fatalf("expected Flow rev 2 on upsert, got %+v", updResp.Flow)
	}
}
