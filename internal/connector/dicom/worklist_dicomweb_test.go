// SPDX-License-Identifier: MPL-2.0

package dicom

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/blob"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/connections"
	dicomdt "github.com/pjlammertyn/joy-connect/internal/datatype/dicom"
	dicomnet "github.com/pjlammertyn/joy-connect/internal/dicom"
	"github.com/pjlammertyn/joy-connect/internal/httpx"
	"github.com/pjlammertyn/joy-connect/internal/script"
	"github.com/pjlammertyn/joy-connect/internal/script/modules"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func openWorklistTestDB(t *testing.T, flowID string) (*sqlite.Store, *clock.Fake) {
	t.Helper()
	ctx := context.Background()
	clk := clock.NewFake(time.Date(2026, 5, 1, 9, 0, 0, 0, time.UTC))
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(t.TempDir(), "mwl.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clk,
	})
	if err != nil {
		t.Fatalf("sqlite.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Submit(ctx, sqlite.Unit{
		Flow: "seed",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx,
				`INSERT INTO flows(id, name, group_name, description, tags_json, enabled, revision, ui_revision, definition_json, definition_hash, ui_json, created_at_ns, updated_at_ns)
				 VALUES (?, 'mwl-flow', '', '', '[]', 1, 1, 1, '{}', 'hash-mwl', '{}', 1, 1)`, flowID)
			return err
		},
	}); err != nil {
		t.Fatalf("seed flow: %v", err)
	}
	return db, clk
}

func makeWorklistDoc(acc, spsID, patID, patName, modality, stationAE, startDate string) *dicomdt.Document {
	doc := dicomdt.NewDocument(dicomnet.TSExplicitVRLE)
	doc.Strict = false
	_ = doc.Set("AccessionNumber", acc)
	_ = doc.Set("PatientID", patID)
	_ = doc.Set("PatientName", patName)
	_ = doc.Set("StudyInstanceUID", dicomdt.NewUUIDDerivedUID())
	doc.Elements["00400100"] = &dicomdt.ElementJSON{
		VR: "SQ",
		Value: []any{
			map[string]any{
				"00080060": map[string]any{"vr": "CS", "Value": []any{modality}},
				"00400001": map[string]any{"vr": "AE", "Value": []any{stationAE}},
				"00400002": map[string]any{"vr": "DA", "Value": []any{startDate}},
				"00400009": map[string]any{"vr": "SH", "Value": []any{spsID}},
			},
		},
	}
	return doc
}

func TestWorklistStoreDestinationAndMWLSCP(t *testing.T) {
	ctx := context.Background()
	db, clk := openWorklistTestDB(t, "flow-mwl")
	ws := NewWorklistStore(db, clk)

	dest := &WorklistDestination{Store: ws, FlowID: "flow-mwl", ExpiresAfter: 48 * time.Hour}
	doc1 := makeWorklistDoc("ACC-100", "SPS-1", "P-1", "Doe^John", "CT", "CT01", "20260501")
	doc2 := makeWorklistDoc("ACC-200", "SPS-2", "P-2", "Smith^Anna", "MR", "MR01", "20260505")
	b1, _ := doc1.Serialize()
	b2, _ := doc2.Serialize()

	if _, err := dest.Handle(ctx, b1, "upsert"); err != nil {
		t.Fatalf("upsert 1: %v", err)
	}
	if _, err := dest.Handle(ctx, b2, "upsert"); err != nil {
		t.Fatalf("upsert 2: %v", err)
	}
	if _, err := dest.Handle(ctx, b1, "invalid-op"); err == nil {
		t.Fatal("expected error for invalid worklist operation")
	}

	// Query with wildcard PatientName (case-insensitive PN) + sequence Modality + date range.
	q := dicomdt.NewDocument(dicomnet.TSExplicitVRLE)
	q.Strict = false
	_ = q.Set("PatientName", "doe*")
	_ = q.Set("AccessionNumber", "")
	q.Elements["00400100"] = &dicomdt.ElementJSON{
		VR: "SQ",
		Value: []any{
			map[string]any{
				"00080060": map[string]any{"vr": "CS", "Value": []any{"CT"}},
				"00400002": map[string]any{"vr": "DA", "Value": []any{"20260501-20260502"}},
			},
		},
	}
	matches, _, err := ws.Query(ctx, "flow-mwl", q, 10)
	if err != nil {
		t.Fatalf("Query: %v", err)
	}
	if len(matches) != 1 {
		t.Fatalf("expected 1 MWL match, got %d", len(matches))
	}
	if acc, _ := matches[0].Get("AccessionNumber"); acc != "ACC-100" {
		t.Fatalf("matched accession = %q, want ACC-100", acc)
	}

	// Full end-to-end MWL C-FIND over net.Pipe with SCP WorklistProvider=true.
	scp := NewSCP(SCPConfig{
		CalledAEs:        []string{"JOY_MWL"},
		WorklistProvider: true,
		WorklistStore:    ws,
		WorklistFlowID:   "flow-mwl",
	}, nil)
	cConn, sConn := net.Pipe()
	errCh := make(chan error, 1)
	go func() {
		errCh <- scp.ServeConn(ctx, sConn, nil, nil)
	}()

	cli := &Client{
		CallingAE: "MODALITY_CT",
		CalledAE:  "JOY_MWL",
		Addr:      "pipe",
		Dial:      func(context.Context, string) (net.Conn, error) { return cConn, nil },
	}
	qBytes, _ := q.Serialize()
	rawMatches, err := cli.Find(ctx, dicomnet.SOPModalityWorklistFind, qBytes)
	if err != nil {
		t.Fatalf("MWL C-FIND failed: %v", err)
	}
	if len(rawMatches) != 1 {
		t.Fatalf("MWL C-FIND matches = %d, want 1", len(rawMatches))
	}
	if serr := <-errCh; serr != nil {
		t.Fatalf("SCP ServeConn: %v", serr)
	}

	// Cancel removes item from active query; delete + expiry pruning.
	if _, err := dest.Handle(ctx, b1, "cancel"); err != nil {
		t.Fatalf("cancel: %v", err)
	}
	afterCancel, _, err := ws.Query(ctx, "flow-mwl", dicomdt.NewDocument(dicomnet.TSExplicitVRLE), 10)
	if err != nil || len(afterCancel) != 1 {
		t.Fatalf("after cancel expected 1 active item, got %d (err=%v)", len(afterCancel), err)
	}
	if _, err := dest.Handle(ctx, b2, "delete"); err != nil {
		t.Fatalf("delete: %v", err)
	}

	// Insert expiring item, advance clock, prune.
	if _, err := ws.Upsert(ctx, "flow-mwl", "EXP|1", doc1, time.Hour); err != nil {
		t.Fatal(err)
	}
	clk.Advance(2 * time.Hour)
	pruned, err := ws.PruneExpired(ctx)
	if err != nil || pruned != 1 {
		t.Fatalf("PruneExpired = (%d, %v), want (1, nil)", pruned, err)
	}
}

type handlerRT struct {
	h http.Handler
}

func (rt handlerRT) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.h.ServeHTTP(rec, req)
	return rec.Result(), nil
}

func TestDICOMwebSTOWQIDOWADOEndToEnd(t *testing.T) {
	ctx := context.Background()
	db, _ := openWorklistTestDB(t, "flow-dw")
	blobs, err := blob.NewStore(blob.StoreOptions{RootDir: filepath.Join(t.TempDir(), "blobs"), DB: db})
	if err != nil {
		t.Fatalf("blob.NewStore: %v", err)
	}

	// Build a valid Part 10 DICOM buffer for STOW-RS.
	doc := dicomdt.NewDocument(dicomnet.TSExplicitVRLE)
	doc.Strict = false
	_ = doc.Set("SOPClassUID", dicomnet.SOPCTImageStorage)
	_ = doc.Set("SOPInstanceUID", "1.2.826.0.1.3680043.8.498.555")
	_ = doc.Set("StudyInstanceUID", "1.2.826.0.1.3680043.8.498.500")
	_ = doc.Set("PatientID", "DW-PAT-1")
	var part10Buf bytes.Buffer
	if err := dicomdt.WritePart10(ctx, &part10Buf, doc, blobs); err != nil {
		t.Fatalf("WritePart10: %v", err)
	}
	part10Bytes := part10Buf.Bytes()

	var ingested []*dicomdt.Document
	stowListener := NewSTOWListener(STOWListenerConfig{}, blobs, func(_ context.Context, _ string, d *dicomdt.Document, _ []blob.Ref) error {
		ingested = append(ingested, d)
		return nil
	})

	mux := http.NewServeMux()
	mux.Handle("/dicomweb/studies", stowListener)
	mux.Handle("/dicomweb/studies/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost:
			stowListener.ServeHTTP(w, r)
		case strings.HasSuffix(r.URL.Path, "/metadata"):
			w.Header().Set("Content-Type", "application/dicom+json")
			raw, _ := doc.Serialize()
			_, _ = w.Write([]byte("[" + string(raw) + "]"))
		case strings.Contains(r.URL.Path, "/frames/"):
			w.Header().Set("Content-Type", `multipart/related; type="application/octet-stream"; boundary="frameb"`)
			_, _ = io.WriteString(w, "--frameb\r\nContent-Type: application/octet-stream\r\n\r\nFRAME1DATA\r\n--frameb--\r\n")
		default:
			w.Header().Set("Content-Type", "application/dicom")
			_, _ = w.Write(part10Bytes)
		}
	}))
	mux.HandleFunc("/dicomweb/qido/studies", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/dicom+json")
		raw, _ := doc.Serialize()
		_, _ = w.Write([]byte("[" + string(raw) + "]"))
	})

	hClient := httpx.NewClient(httpx.ClientOptions{
		Egress:    httpx.EgressPolicy{BaseURL: "https://pacs.example/dicomweb", AllowedHosts: []string{"pacs.example"}, AllowPrivate: true},
		Transport: handlerRT{h: mux},
	})
	dw := NewDICOMwebClient("https://pacs.example/dicomweb", hClient, blobs)

	// 1. STOW-RS valid Part 10 upload -> 200 OK.
	stowRes, err := dw.STOW(ctx, "1.2.826.0.1.3680043.8.498.500", [][]byte{part10Bytes}, false)
	if err != nil {
		t.Fatalf("STOW valid: %v", err)
	}
	if stowRes.StatusCode != http.StatusOK || len(stowRes.Referenced) != 1 || len(ingested) != 1 {
		t.Fatalf("unexpected STOW result: %+v (ingested=%d)", stowRes, len(ingested))
	}

	// 2. STOW-RS partial failure (1 valid + 1 malformed) -> 202 Accepted (succeeds with partialOK=true, fails with partialOK=false).
	if _, err := dw.STOW(ctx, "", [][]byte{part10Bytes, []byte("not-dicom")}, false); err == nil {
		t.Fatal("expected error on partial failure with partialOK=false")
	}
	partRes, err := dw.STOW(ctx, "", [][]byte{part10Bytes, []byte("not-dicom")}, true)
	if err != nil || partRes.StatusCode != http.StatusAccepted || len(partRes.Failed) != 1 {
		t.Fatalf("partial STOW = (%+v, %v), want 202 with 1 failed", partRes, err)
	}

	// 3. QIDO-RS query.
	qidoClient := NewDICOMwebClient("https://pacs.example/dicomweb/qido", hClient, blobs)
	docs, err := qidoClient.QIDO(ctx, "studies", map[string]string{"PatientID": "DW-PAT-1"})
	if err != nil || len(docs) != 1 {
		t.Fatalf("QIDO = (%d docs, %v), want 1", len(docs), err)
	}

	// 4. WADO-RS metadata, instance, and frames.
	metaDocs, err := dw.WADOMetadata(ctx, "1.2.826.0.1.3680043.8.498.500", "1.2.3", "1.2.4")
	if err != nil || len(metaDocs) != 1 {
		t.Fatalf("WADOMetadata = (%d, %v)", len(metaDocs), err)
	}
	instRef, err := dw.WADOInstance(ctx, "1.2.826.0.1.3680043.8.498.500", "1.2.3", "1.2.4", dicomnet.TSExplicitVRLE)
	if err != nil || instRef.Hex() == "" {
		t.Fatalf("WADOInstance = (%v, %v)", instRef, err)
	}
	frameRefs, err := dw.WADOFrames(ctx, "1.2.826.0.1.3680043.8.498.500", "1.2.3", "1.2.4", []int{1})
	if err != nil || len(frameRefs) != 1 {
		t.Fatalf("WADOFrames = (%d, %v)", len(frameRefs), err)
	}

	// Sanity check STOW JSON marshalling.
	if b, err := json.Marshal(stowRes); err != nil || len(b) == 0 {
		t.Fatalf("marshal STOWResult: %v", err)
	}
}

func TestWorklistAndDICOMwebEdgeCasesAndLua(t *testing.T) {
	ctx := context.Background()
	db, clk := openWorklistTestDB(t, "flow-mwl2")
	blobs, err := blob.NewStore(blob.StoreOptions{RootDir: filepath.Join(t.TempDir(), "blobs"), DB: db})
	if err != nil {
		t.Fatal(err)
	}

	// Nil store checks.
	var nilWS *WorklistStore
	if _, err := nilWS.Upsert(ctx, "f", "k", dicomdt.NewDocument(dicomnet.TSExplicitVRLE), 0); err == nil {
		t.Fatal("expected nil store error on Upsert")
	}
	if err := nilWS.Cancel(ctx, "f", "k"); err == nil {
		t.Fatal("expected nil store error on Cancel")
	}
	if err := nilWS.Delete(ctx, "f", "k"); err == nil {
		t.Fatal("expected nil store error on Delete")
	}
	if _, err := nilWS.PruneExpired(ctx); err == nil {
		t.Fatal("expected nil store error on PruneExpired")
	}
	if _, _, err := nilWS.Query(ctx, "f", dicomdt.NewDocument(dicomnet.TSExplicitVRLE), 1); err == nil {
		t.Fatal("expected nil store error on Query")
	}

	ws := NewWorklistStore(db, nil)
	if _, err := ws.Upsert(ctx, "", "k", dicomdt.NewDocument(dicomnet.TSExplicitVRLE), 0); err == nil {
		t.Fatal("expected empty flowID error")
	}
	if _, err := ws.Upsert(ctx, "flow-mwl2", "k", nil, 0); err == nil {
		t.Fatal("expected nil doc error")
	}

	// Default item key generation + empty operation default + expiry default.
	emptyDoc := dicomdt.NewDocument(dicomnet.TSExplicitVRLE)
	emptyDoc.Strict = false
	_ = emptyDoc.Set("PatientID", "P-AUTO")
	rawEmpty, _ := emptyDoc.Serialize()
	dest := &WorklistDestination{Store: ws, FlowID: "flow-mwl2"}
	if _, err := dest.Handle(ctx, rawEmpty, ""); err != nil {
		t.Fatalf("WorklistDestination default op handle: %v", err)
	}
	if _, err := (&WorklistDestination{}).Handle(ctx, rawEmpty, ""); err == nil {
		t.Fatal("expected nil store error on WorklistDestination")
	}
	if _, err := dest.Handle(ctx, []byte("bad-json"), "upsert"); err == nil {
		t.Fatal("expected bad JSON error on WorklistDestination")
	}

	// Detailed WorklistStore query matcher: UI list, open-ended date ranges, ? wildcard, sequence miss.
	dRich := makeWorklistDoc("ACC-701", "SPS-701", "P-701", "Alpha^Test", "US", "US01", "20260510")
	studyUID, _ := dRich.Get("StudyInstanceUID")
	if _, err := ws.Upsert(ctx, "flow-mwl2", "", dRich, 0); err != nil {
		t.Fatalf("Upsert dRich: %v", err)
	}
	qUI := dicomdt.NewDocument(dicomnet.TSExplicitVRLE)
	qUI.Strict = false
	qUI.Elements["0020000D"] = &dicomdt.ElementJSON{VR: "UI", Value: []any{"1.2.3.4", studyUID}}
	qUI.Elements["00080050"] = &dicomdt.ElementJSON{VR: "SH", Value: []any{"ACC-?0*"}}
	qUI.Elements["00400100"] = &dicomdt.ElementJSON{
		VR:    "SQ",
		Value: []any{map[string]any{"00400002": map[string]any{"vr": "DA", "Value": []any{"20260501-"}}}},
	}
	got, _, err := ws.Query(ctx, "", qUI, 0)
	if err != nil || len(got) != 1 {
		t.Fatalf("cross-flow UI/wildcard/open-range Query = (%d, %v), want (1, nil)", len(got), err)
	}
	// Non-matching date upper bound & missing sequence.
	qMiss := dicomdt.NewDocument(dicomnet.TSExplicitVRLE)
	qMiss.Strict = false
	qMiss.Elements["00400100"] = &dicomdt.ElementJSON{
		VR:    "SQ",
		Value: []any{map[string]any{"00400002": map[string]any{"vr": "DA", "Value": []any{"-20260502"}}}},
	}
	if miss, _, err := ws.Query(ctx, "flow-mwl2", qMiss, 5); err != nil || len(miss) != 0 {
		t.Fatalf("expected 0 matches for out-of-range date, got %d (err=%v)", len(miss), err)
	}

	// Lua dicom.deidentify and dicom.worklist via engine.
	cStore, err := connections.NewStore(db, clk, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = cStore.UpsertProfile(ctx, connections.Profile{
		Name: "mwl_pacs", Kind: connections.KindDICOMAE, Enabled: true,
		Config: map[string]any{"ae_title": "JOY_MWL", "host": "mwl.local", "port": float64(11112)},
	})
	if err != nil {
		t.Fatal(err)
	}
	g, err := cStore.UpsertGrant(ctx, "flow-mwl2", "mwl_pacs", []string{"worklist"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cStore.ApproveGrant(ctx, g.ID, "admin"); err != nil {
		t.Fatal(err)
	}

	scp := NewSCP(SCPConfig{CalledAEs: []string{"JOY_MWL"}, WorklistProvider: true, WorklistStore: ws, WorklistFlowID: "flow-mwl2"}, blobs)
	dialMWL := func(context.Context, string) (net.Conn, error) {
		c, s := net.Pipe()
		go func() { _ = scp.ServeConn(ctx, s, nil, nil) }()
		return c, nil
	}
	reg := modules.NewRegistry(modules.Dependencies{
		Connections: cStore, DB: db, Clock: clk,
		Extra: map[string]modules.ExtraInstaller{
			"dicom": NewLuaInstaller(LuaDeps{Connections: cStore, Blobs: blobs, DB: db, Dial: dialMWL, Clock: clk}),
		},
	})
	eng := script.NewEngine(script.EngineOptions{
		ExtraBaseInstaller:       reg.InstallBase,
		ExtraInvocationInstaller: reg.InstallInvocation,
	})
	richBytes, _ := dRich.Serialize()
	comp, err := eng.Compile(ctx, script.Source{
		Name: "mwl_deid_lua",
		Kind: script.KindPreprocessor,
		Code: `
function preprocess(raw, ctx)
  local out, derr = dicom.deidentify(raw, {
    profile = "basic",
    secret = "k",
    retain_uids = false,
    retain_long_modif_dates = true,
    retain_patient_chars = true,
    retain_device_identity = true,
    date_shift_days = 7,
  })
  assert(out ~= nil and derr == nil, "deidentify ok")
  local bad, berr = dicom.deidentify("{not-valid")
  assert(bad == nil and berr ~= nil, "deidentify rejects invalid")
  local mwl, werr = dicom.worklist("mwl_pacs", "{}")
  assert(mwl ~= nil and #mwl >= 1 and werr == nil, "worklist ok")
  local mwlErr, werr2 = dicom.worklist("missing_prof", "{}")
  assert(mwlErr == nil and werr2 ~= nil, "worklist ungranted")
  return raw
end
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer comp.Close()
	if _, err := eng.Run(ctx, comp, script.Input{
		FlowID:     "flow-mwl2",
		RawString:  string(richBytes),
		ExtContext: &modules.CallContext{FlowID: "flow-mwl2", Connector: true, Context: ctx},
	}); err != nil {
		t.Fatalf("Run mwl_deid_lua: %v", err)
	}

	// DICOMweb error paths & STOWListener HTTP status codes.
	var nilDW *DICOMwebClient
	if _, err := nilDW.STOW(ctx, "", [][]byte{{1}}, false); err == nil {
		t.Fatal("expected nil client error on STOW")
	}
	if _, err := nilDW.QIDO(ctx, "studies", nil); err == nil {
		t.Fatal("expected nil client error on QIDO")
	}
	if _, err := nilDW.WADOMetadata(ctx, "1", "2", "3"); err == nil {
		t.Fatal("expected nil client error on WADOMetadata")
	}
	if _, err := nilDW.WADOInstance(ctx, "1", "2", "3", ""); err == nil {
		t.Fatal("expected nil client error on WADOInstance")
	}
	if _, err := nilDW.WADOFrames(ctx, "1", "2", "3", nil); err == nil {
		t.Fatal("expected nil client error on WADOFrames")
	}

	stowListener := NewSTOWListener(STOWListenerConfig{MaxParts: 1, MaxObjectSize: 64}, blobs, func(context.Context, string, *dicomdt.Document, []blob.Ref) error {
		return context.DeadlineExceeded
	})
	// 405 Method Not Allowed
	rec := httptest.NewRecorder()
	stowListener.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/studies", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET STOWListener = %d, want 405", rec.Code)
	}
	// 415 Unsupported Media Type
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/studies", strings.NewReader("hi"))
	req.Header.Set("Content-Type", "application/json")
	stowListener.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("wrong Content-Type STOWListener = %d, want 415", rec.Code)
	}
	// 413 Request Entity Too Large when > MaxParts
	rec = httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/studies/1.2.3", strings.NewReader("--b\r\nContent-Type: application/dicom\r\n\r\na\r\n--b\r\nContent-Type: application/dicom\r\n\r\nb\r\n--b--\r\n"))
	req2.Header.Set("Content-Type", `multipart/related; type="application/dicom"; boundary="b"`)
	stowListener.ServeHTTP(rec, req2)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("MaxParts overflow = %d, want 413", rec.Code)
	}

	// Build Part 10 buffer for fail callback -> 409 Conflict from STOWListener.
	partDoc := dicomdt.NewDocument(dicomnet.TSExplicitVRLE)
	partDoc.Strict = false
	_ = partDoc.Set("SOPClassUID", dicomnet.SOPCTImageStorage)
	_ = partDoc.Set("SOPInstanceUID", "1.2.3.99")
	var partBuf bytes.Buffer
	if err := dicomdt.WritePart10(ctx, &partBuf, partDoc, blobs); err != nil {
		t.Fatal(err)
	}
	bigListener := NewSTOWListener(STOWListenerConfig{}, blobs, func(context.Context, string, *dicomdt.Document, []blob.Ref) error {
		return context.DeadlineExceeded
	})
	rec = httptest.NewRecorder()
	req3 := httptest.NewRequest(http.MethodPost, "/studies", bytes.NewReader(append(append([]byte("--b\r\nContent-Type: application/dicom\r\n\r\n"), partBuf.Bytes()...), []byte("\r\n--b--\r\n")...)))
	req3.Header.Set("Content-Type", `multipart/related; type="application/dicom"; boundary="b"`)
	bigListener.ServeHTTP(rec, req3)
	if rec.Code != http.StatusConflict {
		t.Fatalf("callback fail STOWListener = %d, want 409", rec.Code)
	}

	// Status handling in DICOMwebClient: 409, 500, 400 on STOW; 204 & 500 on QIDO; non-multipart WADOFrames & errors.
	errMux := http.NewServeMux()
	errMux.HandleFunc("/studies/1.2.409", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
	})
	errMux.HandleFunc("/studies/1.2.500", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	})
	errMux.HandleFunc("/studies/1.2.400", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	})
	errMux.HandleFunc("/studies", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	errMux.HandleFunc("/studies/1.2.1/series/1.2.2/instances/1.2.3/frames/1", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = io.WriteString(w, "SINGLEFRAME")
	})
	errMux.HandleFunc("/studies/1.2.1/series/1.2.2/instances/1.2.4/metadata", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	errMux.HandleFunc("/studies/1.2.1/series/1.2.2/instances/1.2.4", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	})
	errClient := httpx.NewClient(httpx.ClientOptions{
		Egress:    httpx.EgressPolicy{BaseURL: "https://dw.example", AllowedHosts: []string{"dw.example"}, AllowPrivate: true},
		Transport: handlerRT{h: errMux},
	})
	dwErr := NewDICOMwebClient("https://dw.example", errClient, blobs)
	if _, err := dwErr.STOW(ctx, "", nil, false); err == nil {
		t.Fatal("expected empty STOW error")
	}
	if _, err := dwErr.STOW(ctx, "1.2.409", [][]byte{{1}}, false); err == nil {
		t.Fatal("expected 409 error")
	}
	if _, err := dwErr.STOW(ctx, "1.2.500", [][]byte{{1}}, false); err == nil {
		t.Fatal("expected 500 error")
	}
	if _, err := dwErr.STOW(ctx, "1.2.400", [][]byte{{1}}, false); err == nil {
		t.Fatal("expected 400 error")
	}
	if emptyQIDO, err := dwErr.QIDO(ctx, "", nil); err != nil || emptyQIDO != nil {
		t.Fatalf("QIDO 204 = (%v, %v), want (nil, nil)", emptyQIDO, err)
	}
	if _, err := dwErr.QIDO(ctx, "studies/1.2.500/series", nil); err == nil {
		t.Fatal("expected QIDO validation/500 error")
	}
	if _, err := dwErr.WADOMetadata(ctx, "1.2.1", "1.2.2", "1.2.4"); err == nil {
		t.Fatal("expected WADOMetadata 404 error")
	}
	if _, err := dwErr.WADOInstance(ctx, "1.2.1", "1.2.2", "1.2.4", ""); err == nil {
		t.Fatal("expected WADOInstance 404 error")
	}
	if frames, err := dwErr.WADOFrames(ctx, "1.2.1", "1.2.2", "1.2.3", nil); err != nil || len(frames) != 1 {
		t.Fatalf("single-frame WADOFrames = (%d, %v), want (1, nil)", len(frames), err)
	}
}
