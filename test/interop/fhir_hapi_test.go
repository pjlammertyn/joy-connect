//go:build interop

// SPDX-License-Identifier: MPL-2.0

package interop_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	fhirconn "github.com/pjlammertyn/joy-connect/internal/connector/fhir"
	fhirmodel "github.com/pjlammertyn/joy-connect/internal/datatype/fhir"
	"github.com/pjlammertyn/joy-connect/internal/httpx"
	"github.com/pjlammertyn/joy-connect/internal/library"
	"github.com/pjlammertyn/joy-connect/internal/script"
	"github.com/pjlammertyn/joy-connect/internal/script/modules"
)

func TestInteropHAPIFHIRLive(t *testing.T) {
	baseURL := requireHTTP(t, "INTEROP_FHIR_URL", "http://127.0.0.1:18080/fhir", "/metadata")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	hc := httpx.NewClient(httpx.ClientOptions{
		Egress: httpx.EgressPolicy{
			BaseURL:      baseURL,
			AllowPrivate: true,
		},
		Timeout: 15 * time.Second,
	})
	sender := fhirconn.NewSender(hc, fhirconn.SenderConfig{
		BaseURL: baseURL,
		Version: fhirmodel.VersionR4,
		Prefer:  "return=representation",
	})

	// 1. Conditional Patient create (If-None-Exist idempotency).
	mrn := fmt.Sprintf("INTEROP-MRN-%d", time.Now().UnixNano())
	patientJSON := []byte(fmt.Sprintf(`{
		"resourceType": "Patient",
		"identifier": [{"system": "urn:joyconnect:interop", "value": %q}],
		"name": [{"family": "Interop", "given": ["Alice"]}],
		"gender": "female"
	}`, mrn))
	ifNoneExist := fmt.Sprintf("identifier=urn:joyconnect:interop|%s", mrn)

	res1, err := sender.Send(ctx, patientJSON, ifNoneExist)
	if err != nil || (res1.StatusCode != http.StatusCreated && res1.StatusCode != http.StatusOK) {
		t.Fatalf("HAPI first conditional create = (%+v, %v)", res1, err)
	}
	res2, err := sender.Send(ctx, patientJSON, ifNoneExist)
	if err != nil || res2.StatusCode != http.StatusOK {
		t.Fatalf("HAPI second conditional create should return existing 200 OK = (%+v, %v)", res2, err)
	}

	// 2. End-to-end HL7v2 -> std.v2tofhir transaction Bundle posted to HAPI FHIR R4.
	hl7util, ok1 := library.FindStdPack("std.hl7util")
	datefmt, ok2 := library.FindStdPack("std.datefmt")
	v2tofhir, ok3 := library.FindStdPack("std.v2tofhir")
	if !ok1 || !ok2 || !ok3 {
		t.Fatal("missing standard packs")
	}

	reg := modules.NewRegistry(modules.Dependencies{})
	eng := script.NewEngine(script.EngineOptions{
		ExtraBaseInstaller:       reg.InstallBase,
		ExtraInvocationInstaller: reg.InstallInvocation,
	})
	comp, err := eng.Compile(ctx, script.Source{
		Name: "v2_to_fhir_hapi.lua",
		Kind: script.KindTransformer,
		Libraries: map[string]script.LibrarySource{
			"std.hl7util":  {Name: hl7util.Name, Version: hl7util.Version, Code: hl7util.Code},
			"std.datefmt":  {Name: datefmt.Name, Version: datefmt.Version, Code: datefmt.Code},
			"std.v2tofhir": {Name: v2tofhir.Name, Version: v2tofhir.Version, Code: v2tofhir.Code},
		},
		Code: `
local v2fhir = require("std.v2tofhir")
function transform(msg, ctx)
  local parsed = hl7.parse(msg:to_string())
  local bundle = v2fhir.to_bundle(parsed)
  return json.encode(bundle)
end
`,
	})
	if err != nil {
		t.Fatalf("Compile v2_to_fhir_hapi: %v", err)
	}
	defer comp.Close()

	runOut, err := eng.Run(ctx, comp, script.Input{
		FlowID:       "interop-fhir",
		InboundType:  "hl7v2",
		OutboundType: "json",
		Document:     fmt.Sprintf("MSH|^~\\&|LAB|HOSP|JC|HAPI|20261213100000||ORU^R01|%d|P|2.5.1\rPID|1||%s^^^HOSP||INTEROP^BOB||19820401|M\rOBX|1|NM|718-7^Hgb||13.8|g/dL\r", time.Now().UnixNano(), mrn),
	})
	if err != nil {
		t.Fatalf("Run v2tofhir: %v", err)
	}

	bRes, err := sender.Send(ctx, runOut.RawOutput, "")
	if err != nil || bRes.StatusCode < 200 || bRes.StatusCode >= 300 {
		t.Fatalf("HAPI transaction Bundle post = (%+v, %v)", bRes, err)
	}
	var parsedResp map[string]any
	if err := json.Unmarshal(bRes.Body, &parsedResp); err != nil {
		t.Fatalf("decode HAPI response: %v", err)
	}
	if parsedResp["resourceType"] != "Bundle" {
		t.Fatalf("expected Bundle response from HAPI, got %+v", parsedResp)
	}
}
