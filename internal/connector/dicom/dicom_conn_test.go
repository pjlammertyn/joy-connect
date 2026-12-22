// SPDX-License-Identifier: MPL-2.0

package dicom

import (
	"bytes"
	"context"
	"database/sql"
	"net"
	"path/filepath"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/blob"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/connections"
	dicomdt "github.com/pjlammertyn/joy-connect/internal/datatype/dicom"
	dicomnet "github.com/pjlammertyn/joy-connect/internal/dicom"
	"github.com/pjlammertyn/joy-connect/internal/script"
	"github.com/pjlammertyn/joy-connect/internal/script/modules"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func TestSCPSenderOpsAndLuaModule(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(tmp, "dc.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clock.Real(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	if err := db.Submit(ctx, sqlite.Unit{
		Flow: "seed",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO flows(id, name, definition_json, definition_hash, created_at_ns, updated_at_ns) VALUES ('f-dc', 'DICOM', '{}', 'h', 1, 1)`)
			return err
		},
	}); err != nil {
		t.Fatal(err)
	}

	blobs, err := blob.NewStore(blob.StoreOptions{RootDir: tmp, DB: db})
	if err != nil {
		t.Fatal(err)
	}
	scp := NewSCP(SCPConfig{CalledAEs: []string{"PACS"}}, blobs)

	// Helper dialing an in-memory pipe connection served by SCP
	serveOne := func(onStore func(context.Context, ReceivedObject) error) dicomnet.DialFunc {
		return func(_ context.Context, _ string) (net.Conn, error) {
			c, s := net.Pipe()
			go func() {
				_ = scp.ServeConn(ctx, s, onStore, &dicomnet.Handlers{
					OnFind: func(context.Context, []byte) ([][]byte, error) {
						return [][]byte{[]byte(`{"StudyInstanceUID":"1.2.3"}`)}, nil
					},
					OnMove: func(context.Context, string, []byte) (uint16, uint16, error) { return 2, 0, nil },
					OnGet: func(context.Context, []byte) ([]struct {
						SOPClass    string
						SOPInstance string
						Dataset     []byte
					}, error) {
						return []struct {
							SOPClass    string
							SOPInstance string
							Dataset     []byte
						}{{SOPClass: dicomnet.SOPCTImageStorage, SOPInstance: "1.2.3.4", Dataset: []byte("IMG")}}, nil
					},
				})
			}()
			return c, nil
		}
	}

	var stored *ReceivedObject
	sender := NewSender(SenderConfig{
		CallingAE: "JC_SCU",
		CalledAE:  "PACS",
		Addr:      "pipe",
		Dial: serveOne(func(_ context.Context, obj ReceivedObject) error {
			stored = &obj
			return nil
		}),
	}, blobs)

	doc := dicomdt.NewDocument(dicomnet.TSExplicitVRLE)
	_ = doc.Set("SOPClassUID", dicomnet.SOPCTImageStorage)
	_ = doc.Set("SOPInstanceUID", dicomdt.NewUUIDDerivedUID())
	if err := sender.SendDocument(ctx, doc); err != nil {
		t.Fatalf("SendDocument: %v", err)
	}
	if stored == nil || stored.BlobRef == nil || stored.Document == nil {
		t.Fatalf("expected ReceivedObject with offloaded blob ref, got %+v", stored)
	}

	cli := &Client{
		CallingAE: "JC_SCU",
		CalledAE:  "PACS",
		Addr:      "pipe",
		Dial:      serveOne(nil),
		DB:        db,
		FlowID:    "f-dc",
	}
	if err := cli.Echo(ctx); err != nil {
		t.Fatalf("Client.Echo: %v", err)
	}
	if matches, err := cli.Find(ctx, "", []byte("{}")); err != nil || len(matches) != 1 {
		t.Fatalf("Client.Find = (%d, %v)", len(matches), err)
	}
	if job, err := cli.Move(ctx, "", "DEST", "1.2.3", []byte("{}")); err != nil || job.Completed != 2 {
		t.Fatalf("Client.Move = (%+v, %v)", job, err)
	}
	if n, err := cli.Get(ctx, "", []byte("{}"), nil); err != nil || n != 1 {
		t.Fatalf("Client.Get = (%d, %v)", n, err)
	}

	// Verify grant-gated dicom Lua module
	cStore, _ := connections.NewStore(db, nil, nil)
	_, _ = cStore.UpsertProfile(ctx, connections.Profile{
		Name:    "pacs_main",
		Kind:    connections.KindDICOMAE,
		Enabled: true,
		Config:  map[string]any{"ae_title": "PACS", "host": "pacs.local", "port": float64(11112)},
	})
	g, _ := cStore.UpsertGrant(ctx, "f-dc", "pacs_main", []string{"c_echo", "c_find"})
	_, _ = cStore.ApproveGrant(ctx, g.ID, "admin")

	reg := modules.NewRegistry(modules.Dependencies{
		Connections: cStore,
		DB:          db,
		Clock:       clock.Real(),
		Extra: map[string]modules.ExtraInstaller{
			"dicom": NewLuaInstaller(LuaDeps{
				Connections: cStore,
				Blobs:       blobs,
				DB:          db,
				Dial:        serveOne(nil),
				Clock:       clock.Real(),
			}),
		},
	})
	eng := script.NewEngine(script.EngineOptions{
		ExtraBaseInstaller:       reg.InstallBase,
		ExtraInvocationInstaller: reg.InstallInvocation,
	})
	comp, err := eng.Compile(ctx, script.Source{
		Name: "dicom_lua",
		Kind: script.KindTransformer,
		Code: `
function transform(msg, ctx)
  assert(dicom.echo("pacs_main") == true, "dicom.echo")
  local res = dicom.find("pacs_main", "{}")
  assert(res ~= nil and #res == 1, "dicom.find")
  assert(string.sub(dicom.uid(), 1, 5) == "2.25.", "dicom.uid")
  return msg
end
`,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer comp.Close()
	if _, err := eng.Run(ctx, comp, script.Input{
		FlowID:     "f-dc",
		ExtContext: &modules.CallContext{FlowID: "f-dc", Connector: true, Context: ctx},
	}); err != nil {
		t.Fatalf("Run dicom Lua test: %v", err)
	}

	// Extra coverage: nil doc, BulkDataURI SendDocument, denied Lua grant
	if err := sender.SendDocument(ctx, nil); err == nil {
		t.Fatal("expected nil doc error")
	}
	refBulk, leaseBulk, err := blobs.Put(ctx, bytes.NewReader([]byte("BULK_PIXEL_BYTES")), blob.PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = leaseBulk.Release(ctx) }()
	docBulk := dicomdt.NewDocument(dicomnet.TSExplicitVRLE)
	_ = docBulk.Set("SOPClassUID", dicomnet.SOPCTImageStorage)
	_ = docBulk.Set("SOPInstanceUID", dicomdt.NewUUIDDerivedUID())
	_ = docBulk.SetBulk("PixelData", refBulk.String(), "OB")
	if err := sender.SendDocument(ctx, docBulk); err != nil {
		t.Fatalf("SendDocument BulkDataURI: %v", err)
	}
	if _, err := (&Client{CallingAE: "SCU", CalledAE: "PACS", Addr: "pipe", Dial: serveOne(nil)}).Find(ctx, "", nil); err != nil {
		t.Fatalf("default MaxPDU Client.Find: %v", err)
	}
	// Cover invalid BulkDataURI in SendDocument and denied Lua calls
	badBulk := dicomdt.NewDocument(dicomnet.TSExplicitVRLE)
	_ = badBulk.Set("SOPClassUID", dicomnet.SOPCTImageStorage)
	_ = badBulk.Set("SOPInstanceUID", dicomdt.NewUUIDDerivedUID())
	_ = badBulk.SetBulk("PixelData", "bad-uri", "OB")
	if err := sender.SendDocument(ctx, badBulk); err == nil {
		t.Fatal("expected invalid BulkDataURI error")
	}
	// Ungranted/wrong profile kind Lua error branches
	_, _ = cStore.UpsertProfile(ctx, connections.Profile{
		Name: "not_dicom", Kind: connections.KindHTTP, Enabled: true,
		Config: map[string]any{"base_url": "https://api.example.org"},
	})
	gHTTP, _ := cStore.UpsertGrant(ctx, "f-dc", "not_dicom", []string{"c_echo", "c_find"})
	_, _ = cStore.ApproveGrant(ctx, gHTTP.ID, "admin")
	compDeny, _ := eng.Compile(ctx, script.Source{
		Name: "dicom_deny",
		Kind: script.KindTransformer,
		Code: `
function transform(msg, ctx)
  local ok1, e1 = dicom.echo("missing_prof")
  assert(not ok1 and e1 ~= nil)
  local ok2, e2 = dicom.echo("not_dicom")
  assert(not ok2 and e2 ~= nil)
  local f1, ef1 = dicom.find("not_dicom", "{}")
  assert(f1 == nil and ef1 ~= nil)
  return msg
end
`,
	})
	defer compDeny.Close()
	if _, err := eng.Run(ctx, compDeny, script.Input{
		FlowID:     "f-dc",
		ExtContext: &modules.CallContext{FlowID: "f-dc", Connector: true, Context: ctx},
	}); err != nil {
		t.Fatalf("Run dicom_deny: %v", err)
	}
}
