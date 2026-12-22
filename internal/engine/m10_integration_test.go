// SPDX-License-Identifier: MPL-2.0

package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/blob"
	jclk "github.com/pjlammertyn/joy-connect/internal/clock"
	dicomconn "github.com/pjlammertyn/joy-connect/internal/connector/dicom"
	dicomdt "github.com/pjlammertyn/joy-connect/internal/datatype/dicom"
	dicomnet "github.com/pjlammertyn/joy-connect/internal/dicom"
	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/livestore"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

type rtHandler func(*http.Request) (*http.Response, error)

func (f rtHandler) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestM10WorklistAndDICOMwebEngineDestinations(t *testing.T) {
	ctx := context.Background()
	clk := jclk.NewFake(time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC))
	dir := t.TempDir()
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(dir, "cp.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clk,
	})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	defer func() { _ = db.Close() }()

	blobs, err := blob.NewStore(blob.StoreOptions{RootDir: filepath.Join(dir, "blobs"), DB: db})
	if err != nil {
		t.Fatalf("blob.NewStore: %v", err)
	}
	flowStore, err := flows.NewStore(db, clk, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	liveStore, err := livestore.New(db, clk, nil)
	if err != nil {
		t.Fatal(err)
	}

	stowHits := 0
	stowSrv := dicomconn.NewSTOWListener(dicomconn.STOWListenerConfig{}, blobs, func(_ context.Context, _ string, _ *dicomdt.Document, _ []blob.Ref) error {
		stowHits++
		return nil
	})

	mgr, err := NewManager(Options{
		Flows: flowStore,
		Live:  liveStore,
		DB:    db,
		Blobs: blobs,
		Clock: clk,
		HTTPTransport: rtHandler(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			stowSrv.ServeHTTP(rec, r)
			return rec.Result(), nil
		}),
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer func() { _ = mgr.Shutdown(ctx) }()

	// 1. Flow feeding dicom-worklist destination.
	flWL, err := flowStore.Create(ctx, flows.CreateInput{
		Name:    "mwl-feed",
		Enabled: true,
		Definition: flows.Definition{
			Storage: flows.StorageConfig{Preset: flows.PresetProduction},
			Nodes: []flows.Node{
				{ID: "in", Kind: flows.NodeInput, Type: "memory", InboundType: "dicom", OutboundType: "dicom"},
				{ID: "wl", Kind: flows.NodeOutput, Type: "dicom-worklist", OutboundType: "dicom", Queue: &flows.QueueConfig{Mode: "never"}, Properties: json.RawMessage(`{"operation":"upsert"}`)},
			},
			Edges: []flows.Edge{{From: "in", To: "wl"}},
		},
	})
	if err != nil {
		t.Fatalf("Create mwl-feed: %v", err)
	}
	if _, err := mgr.StartFlow(ctx, flWL.ID); err != nil {
		t.Fatalf("StartFlow mwl-feed: %v", err)
	}
	wlDoc := dicomdt.NewDocument(dicomnet.TSExplicitVRLE)
	wlDoc.Strict = false
	_ = wlDoc.Set("AccessionNumber", "ACC-ENG-1")
	_ = wlDoc.Set("PatientID", "P-ENG-1")
	wlRaw, _ := wlDoc.Serialize()
	resWL, err := mgr.SubmitMessage(ctx, flWL.ID, "in", wlRaw, nil)
	if err != nil || !resWL.Accepted {
		t.Fatalf("SubmitMessage mwl-feed = (%+v, %v)", resWL, err)
	}

	ws := dicomconn.NewWorklistStore(db, clk)
	matches, _, err := ws.Query(ctx, flWL.ID, dicomdt.NewDocument(dicomnet.TSExplicitVRLE), 10)
	if err != nil || len(matches) != 1 {
		t.Fatalf("expected 1 worklist entry from engine pipeline, got %d (err=%v)", len(matches), err)
	}

	// 2. Flow feeding dicomweb-sender destination.
	flDW, err := flowStore.Create(ctx, flows.CreateInput{
		Name:    "stow-out",
		Enabled: true,
		Definition: flows.Definition{
			Storage: flows.StorageConfig{Preset: flows.PresetProduction},
			Nodes: []flows.Node{
				{ID: "in", Kind: flows.NodeInput, Type: "memory", InboundType: "raw", OutboundType: "raw"},
				{ID: "dw", Kind: flows.NodeOutput, Type: "dicomweb-sender", OutboundType: "raw", Queue: &flows.QueueConfig{Mode: "never"}, Properties: json.RawMessage(`{"base_url":"https://pacs.example/dicomweb"}`)},
			},
			Edges: []flows.Edge{{From: "in", To: "dw"}},
		},
	})
	if err != nil {
		t.Fatalf("Create stow-out: %v", err)
	}
	if _, err := mgr.StartFlow(ctx, flDW.ID); err != nil {
		t.Fatalf("StartFlow stow-out: %v", err)
	}

	p10Doc := dicomdt.NewDocument(dicomnet.TSExplicitVRLE)
	p10Doc.Strict = false
	_ = p10Doc.Set("SOPClassUID", dicomnet.SOPCTImageStorage)
	_ = p10Doc.Set("SOPInstanceUID", dicomdt.NewUUIDDerivedUID())
	var p10 bytes.Buffer
	if err := dicomdt.WritePart10(ctx, &p10, p10Doc, blobs); err != nil {
		t.Fatalf("WritePart10: %v", err)
	}
	resDW, err := mgr.SubmitMessage(ctx, flDW.ID, "in", p10.Bytes(), nil)
	if err != nil || !resDW.Accepted || stowHits != 1 {
		t.Fatalf("SubmitMessage stow-out = (%+v, %v, stowHits=%d)", resDW, err, stowHits)
	}
}
