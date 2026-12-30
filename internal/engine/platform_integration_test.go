// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/blob"
	jclk "github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/connections"
	dicomconn "github.com/pjlammertyn/joy-connect/internal/connector/dicom"
	"github.com/pjlammertyn/joy-connect/internal/datatype"
	dicomdt "github.com/pjlammertyn/joy-connect/internal/datatype/dicom"
	dicomnet "github.com/pjlammertyn/joy-connect/internal/dicom"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/library"
	"github.com/pjlammertyn/joy-connect/internal/livestore"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

type engineRTFunc func(*http.Request) (*http.Response, error)

func (f engineRTFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestPlatformEngineDatatypesAndConnectors(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(tmp, "eng.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      jclk.Real(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	flStore, err := flows.NewStore(db, jclk.Real(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	lvStore, err := livestore.New(db, jclk.Real(), nil)
	if err != nil {
		t.Fatal(err)
	}
	blStore, _ := blob.NewStore(blob.StoreOptions{RootDir: tmp, DB: db})
	cnStore, _ := connections.NewStore(db, nil, nil)
	libStore, _ := library.NewStore(library.StoreOptions{DB: db})

	var httpDispatched int
	mgr, err := NewManager(Options{
		Flows:       flStore,
		Live:        lvStore,
		DB:          db,
		Blobs:       blStore,
		Connections: cnStore,
		Libraries:   libStore,
		Clock:       jclk.Real(),
		HTTPTransport: engineRTFunc(func(r *http.Request) (*http.Response, error) {
			httpDispatched++
			rec := httptest.NewRecorder()
			rec.WriteHeader(http.StatusOK)
			_, _ = rec.WriteString(`{"ok":true}`)
			return rec.Result(), nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgr.Shutdown(ctx) }()

	// Verify parsePayload handles FHIR and DICOM JSON cleanly
	fdoc, err := parsePayload(datatype.TypeFHIR, []byte(`{"resourceType":"Patient","id":"p1"}`))
	if err != nil || fdoc.Type() != datatype.TypeFHIR {
		t.Fatalf("parsePayload fhir = (%v, %v)", fdoc, err)
	}
	ddoc, err := parsePayload(datatype.TypeDICOM, []byte(`{"00100010":{"vr":"PN","Value":[{"Alphabetic":"DOE^J"}]}}`))
	if err != nil || ddoc.Type() != datatype.TypeDICOM {
		t.Fatalf("parsePayload dicom = (%v, %v)", ddoc, err)
	}

	// Create and run an HTTP-sender flow synchronously
	props, _ := json.Marshal(map[string]any{"url": "https://api.example.org/ingest", "method": "POST"})
	fl, err := flStore.Create(ctx, flows.CreateInput{
		Name:    "FHIR HTTP Out",
		Enabled: true,
		Definition: flows.Definition{
			Nodes: []flows.Node{
				{ID: "in", Kind: flows.NodeInput, Type: "memory", InboundType: datatype.TypeFHIR},
				{ID: "out", Kind: flows.NodeOutput, Type: "http", OutboundType: datatype.TypeFHIR, Properties: props, Queue: &flows.QueueConfig{Mode: "never"}},
			},
			Edges: []flows.Edge{{From: "in", To: "out"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.StartFlow(ctx, fl.ID); err != nil {
		t.Fatal(err)
	}
	res, err := mgr.SubmitMessage(ctx, fl.ID, "in", []byte(`{"resourceType":"Patient","id":"p42"}`), nil)
	if err != nil || res.Status != livestore.StatusSent || httpDispatched != 1 {
		t.Fatalf("SubmitMessage HTTP out = (%+v, dispatched=%d, %v)", res, httpDispatched, err)
	}

	// Cover FHIR, flow-writer, script, and DICOM destination node dispatches + NewScriptEngine + Part10 parse
	fhirProps, _ := json.Marshal(map[string]any{"base_url": "https://api.example.org/r4", "version": "R4"})
	flFHIR, err := flStore.Create(ctx, flows.CreateInput{
		Name:    "FHIR Out",
		Enabled: true,
		Definition: flows.Definition{
			Nodes: []flows.Node{
				{ID: "in", Kind: flows.NodeInput, Type: "memory", InboundType: datatype.TypeFHIR},
				{ID: "out", Kind: flows.NodeOutput, Type: "fhir-sender", OutboundType: datatype.TypeFHIR, Properties: fhirProps, Queue: &flows.QueueConfig{Mode: "never"}},
			},
			Edges: []flows.Edge{{From: "in", To: "out"}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = mgr.StartFlow(ctx, flFHIR.ID)
	if r2, err := mgr.SubmitMessage(ctx, flFHIR.ID, "in", []byte(`{"resourceType":"Patient","id":"p9"}`), nil); err != nil || r2.Status != livestore.StatusSent {
		t.Fatalf("SubmitMessage FHIR out = (%+v, %v)", r2, err)
	}

	mgr.flowRouter.RegisterTarget(fl.ID, []string{"*"})
	flowOutProps, _ := json.Marshal(map[string]any{"target_flow_id": fl.ID, "target_node_id": "in"})
	flChain, _ := flStore.Create(ctx, flows.CreateInput{
		Name:    "CrossFlow Writer",
		Enabled: true,
		Definition: flows.Definition{
			Nodes: []flows.Node{
				{ID: "in", Kind: flows.NodeInput, Type: "memory", InboundType: datatype.TypeFHIR},
				{ID: "fw", Kind: flows.NodeOutput, Type: "flow-writer", OutboundType: datatype.TypeFHIR, Properties: flowOutProps, Queue: &flows.QueueConfig{Mode: "never"}},
			},
			Edges: []flows.Edge{{From: "in", To: "fw"}},
		},
	})
	_, _ = mgr.StartFlow(ctx, flChain.ID)
	if r3, err := mgr.SubmitMessage(ctx, flChain.ID, "in", []byte(`{"resourceType":"Patient","id":"p10"}`), nil); err != nil || r3.Status != livestore.StatusSent {
		t.Fatalf("SubmitMessage flow-writer = (%+v, %v)", r3, err)
	}

	scrProps, _ := json.Marshal(map[string]any{"code": `function send(msg, ctx) return "SENT" end`})
	flScr, _ := flStore.Create(ctx, flows.CreateInput{
		Name:    "Script Dest",
		Enabled: true,
		Definition: flows.Definition{
			Nodes: []flows.Node{
				{ID: "in", Kind: flows.NodeInput, Type: "memory", InboundType: datatype.TypeRaw},
				{ID: "sd", Kind: flows.NodeOutput, Type: "script-dest", OutboundType: datatype.TypeRaw, Properties: scrProps, Queue: &flows.QueueConfig{Mode: "never"}},
			},
			Edges: []flows.Edge{{From: "in", To: "sd"}},
		},
	})
	_, _ = mgr.StartFlow(ctx, flScr.ID)
	if r4, err := mgr.SubmitMessage(ctx, flScr.ID, "in", []byte("hello"), nil); err != nil || r4.Status != livestore.StatusSent {
		t.Fatalf("SubmitMessage script-dest = (%+v, %v)", r4, err)
	}

	// JS flow with edge filter + transformer + script-dest alongside built-in Lua std.* packs
	jsDestProps, _ := json.Marshal(map[string]any{
		"code": `function send(msg, ctx) { return { status: "SENT", response: "JS_ACK" }; }`,
	})
	flJS, err := flStore.Create(ctx, flows.CreateInput{
		Name:    "JS Pipeline",
		Enabled: true,
		Definition: flows.Definition{
			ScriptLanguage: "js",
			Nodes: []flows.Node{
				{ID: "in", Kind: flows.NodeInput, Type: "memory", InboundType: datatype.TypeHL7v2},
				{ID: "sd", Kind: flows.NodeOutput, Type: "script-dest", OutboundType: datatype.TypeHL7v2, Properties: jsDestProps, Queue: &flows.QueueConfig{Mode: "never"}},
			},
			Edges: []flows.Edge{{
				From: "in",
				To:   "sd",
				Filter: &flows.ScriptSpec{
					Script: `function filter(msg, ctx) { return msg.get("MSH.9.1") === "ADT"; }`,
				},
				Transformer: &flows.ScriptSpec{
					Script: `function transform(msg, ctx) { msg.set("PID.5.1", (msg.get("PID.5.1") || "").toUpperCase()); return msg; }`,
				},
			}},
		},
	})
	if err != nil {
		t.Fatalf("Create JS flow: %v", err)
	}
	if _, err := mgr.StartFlow(ctx, flJS.ID); err != nil {
		t.Fatalf("StartFlow JS flow: %v", err)
	}
	rJS, err := mgr.SubmitMessage(ctx, flJS.ID, "in", []byte("MSH|^~\\&|A|B|C|D|2026||ADT^A01|1|P|2.5\rPID|1||P1||doe^jane\r"), nil)
	if err != nil || rJS.Status != livestore.StatusSent {
		t.Fatalf("SubmitMessage JS flow = (%+v, %v)", rJS, err)
	}

	// DICOM Part10 parsePayload + DICOM sender dispatch over pipe
	dDoc := dicomdt.NewDocument(dicomnet.TSExplicitVRLE)
	_ = dDoc.Set("SOPClassUID", dicomnet.SOPCTImageStorage)
	_ = dDoc.Set("SOPInstanceUID", dicomdt.NewUUIDDerivedUID())
	var p10 bytes.Buffer
	_ = dicomdt.WritePart10(ctx, &p10, dDoc, nil)
	if parsedP10, err := parsePayload(datatype.TypeDICOM, p10.Bytes()); err != nil || parsedP10.Type() != datatype.TypeDICOM {
		t.Fatalf("parsePayload Part10 = (%v, %v)", parsedP10, err)
	}
	scp := dicomconn.NewSCP(dicomconn.SCPConfig{CalledAEs: []string{"PACS"}}, blStore)
	mgr.dicomDial = func(context.Context, string) (net.Conn, error) {
		c, s := net.Pipe()
		go func() { _ = scp.ServeConn(ctx, s, nil, nil) }()
		return c, nil
	}
	dcProps, _ := json.Marshal(map[string]any{"calling_ae": "JC", "called_ae": "PACS", "addr": "pipe", "sop_class_uid": dicomnet.SOPCTImageStorage})
	flDC, _ := flStore.Create(ctx, flows.CreateInput{
		Name:    "DICOM Dest",
		Enabled: true,
		Definition: flows.Definition{
			Nodes: []flows.Node{
				{ID: "in", Kind: flows.NodeInput, Type: "memory", InboundType: datatype.TypeDICOM},
				{ID: "dc", Kind: flows.NodeOutput, Type: "dicom-sender", OutboundType: datatype.TypeDICOM, Properties: dcProps, Queue: &flows.QueueConfig{Mode: "never"}},
			},
			Edges: []flows.Edge{{From: "in", To: "dc"}},
		},
	})
	_, _ = mgr.StartFlow(ctx, flDC.ID)
	if r5, err := mgr.SubmitMessage(ctx, flDC.ID, "in", []byte(`{"00100010":{"vr":"PN","Value":[{"Alphabetic":"A"}]}}`), nil); err != nil || r5.Status != livestore.StatusSent {
		t.Fatalf("SubmitMessage dicom-sender = (%+v, %v)", r5, err)
	}
	if se := NewScriptEngine(Options{DB: db, Blobs: blStore, Connections: cnStore}); se == nil {
		t.Fatal("NewScriptEngine nil")
	}
}
