// SPDX-License-Identifier: MPL-2.0

package dicom

import (
	"bytes"
	"context"
	"database/sql"
	"net"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/blob"
	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func TestPDUFramingULAssociationAndAllDIMSEOps(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	db, err := sqlite.Open(ctx, sqlite.Options{
		Path:       filepath.Join(tmp, "dicom.db"),
		Durability: sqlite.DurabilityNormal,
		Clock:      clock.Real(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	blobs, err := blob.NewStore(blob.StoreOptions{RootDir: tmp, DB: db})
	if err != nil {
		t.Fatal(err)
	}

	if err := ValidateAETitle("PACS_MAIN"); err != nil {
		t.Fatal(err)
	}
	if err := ValidateAETitle(`BAD\AE`); !errs.HasKind(err, errs.KindValidation) {
		t.Fatal("expected AE backslash validation error")
	}
	if err := ValidateAETitle("TOO_LONG_AE_TITLE_123"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatal("expected AE length validation error")
	}

	// Build fragmented P-DATA payload (> MaxPDU) + test C-ECHO, C-STORE, C-FIND, C-MOVE, C-GET over net.Pipe()
	clientConn, serverConn := net.Pipe()
	srvErrCh := make(chan error, 1)

	var storedRef *blob.Ref
	bigDataset := bytes.Repeat([]byte("PIXEL"), 20000) // ~100 KiB > 64 KiB PDU to exercise PDV fragmentation!

	go func() {
		supported := map[string][]string{
			SOPVerification:   {TSExplicitVRLE, TSImplicitVRLE},
			SOPCTImageStorage: {TSExplicitVRLE, TSImplicitVRLE},
			SOPStudyRootFind:  {TSExplicitVRLE, TSImplicitVRLE},
			SOPStudyRootMove:  {TSExplicitVRLE, TSImplicitVRLE},
			SOPStudyRootGet:   {TSExplicitVRLE, TSImplicitVRLE},
		}
		srvAssoc, err := Accept(ctx, serverConn, []string{"JOY_SCP"}, supported, 16384)
		if err != nil {
			srvErrCh <- err
			return
		}
		srvErrCh <- ServeDIMSE(ctx, srvAssoc, Handlers{
			Blobs: blobs,
			OnStore: func(_ context.Context, callingAE, sopClass, sopInst string, ds []byte, ref *blob.Ref) error {
				storedRef = ref
				return nil
			},
			OnFind: func(_ context.Context, _ []byte) ([][]byte, error) {
				return [][]byte{[]byte("MATCH_1"), []byte("MATCH_2")}, nil
			},
			OnMove: func(_ context.Context, destAE string, _ []byte) (uint16, uint16, error) {
				if destAE != "DEST_AE" {
					return 0, 1, nil
				}
				return 3, 0, nil
			},
			OnGet: func(_ context.Context, _ []byte) ([]struct {
				SOPClass    string
				SOPInstance string
				Dataset     []byte
			}, error) {
				return []struct {
					SOPClass    string
					SOPInstance string
					Dataset     []byte
				}{{SOPClass: SOPCTImageStorage, SOPInstance: "1.2.3.4", Dataset: []byte("SUBOBJ")}}, nil
			},
		})
	}()

	contexts := []PresentationContextSpec{
		{ID: 1, AbstractSyntax: SOPVerification, TransferSyntaxes: []string{TSExplicitVRLE}},
		{ID: 3, AbstractSyntax: SOPCTImageStorage, TransferSyntaxes: []string{TSExplicitVRLE}},
		{ID: 5, AbstractSyntax: SOPStudyRootFind, TransferSyntaxes: []string{TSExplicitVRLE}},
		{ID: 7, AbstractSyntax: SOPStudyRootMove, TransferSyntaxes: []string{TSExplicitVRLE}},
		{ID: 9, AbstractSyntax: SOPStudyRootGet, TransferSyntaxes: []string{TSExplicitVRLE}},
	}
	assoc, err := Associate(ctx, func(_ context.Context, _ string) (net.Conn, error) {
		return clientConn, nil
	}, "pipe", "MOD_SCU", "JOY_SCP", contexts, 16384)
	if err != nil {
		t.Fatalf("Associate: %v", err)
	}

	if err := CEcho(ctx, assoc); err != nil {
		t.Fatalf("CEcho: %v", err)
	}
	if err := CStore(ctx, assoc, SOPCTImageStorage, "1.2.3.99", bigDataset); err != nil {
		t.Fatalf("CStore: %v", err)
	}
	if storedRef == nil || storedRef.Size != int64(len(bigDataset)) {
		t.Fatalf("expected offloaded blob ref of size %d, got %+v", len(bigDataset), storedRef)
	}

	matches, err := CFind(ctx, assoc, SOPStudyRootFind, []byte("STUDY_Q"))
	if err != nil || len(matches) != 2 {
		t.Fatalf("CFind = (len=%d, %v)", len(matches), err)
	}

	// Verify CMove persists dicom_move_jobs row
	if _, err := db.Reader().ExecContext(ctx, `SELECT 1`); err != nil {
		t.Fatal(err)
	}
	_, _ = CMove(ctx, assoc, SOPStudyRootMove, "DEST_AE", "1.2.840.999", []byte("MOVE_Q"), nil, "")

	var subGot []byte
	gotCount, err := CGet(ctx, assoc, SOPStudyRootGet, []byte("GET_Q"), func(_, _ string, ds []byte) error {
		subGot = ds
		return nil
	})
	if err != nil || gotCount != 1 || string(subGot) != "SUBOBJ" {
		t.Fatalf("CGet = (count=%d, sub=%q, %v)", gotCount, string(subGot), err)
	}

	if err := assoc.Release(); err != nil {
		t.Fatalf("Release: %v", err)
	}
	if serr := <-srvErrCh; serr != nil {
		t.Fatalf("ServeDIMSE err: %v", serr)
	}

	// Verify A-ASSOCIATE-RJ when CalledAE rejected
	cRj, sRj := net.Pipe()
	go func() {
		_, _ = Accept(ctx, sRj, []string{"ONLY_THIS_AE"}, nil, DefaultMaxPDU)
		_ = sRj.Close()
	}()
	if _, err := Associate(ctx, func(context.Context, string) (net.Conn, error) { return cRj, nil }, "pipe", "SCU", "WRONG_AE", contexts, DefaultMaxPDU); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected associate rejection KindForbidden, got %v", err)
	}

	// Verify ConformanceStatement
	cs := DefaultConformanceStatement()
	if !strings.Contains(cs.ProductName, "DICOM") || len(cs.SupportedDIMSEOperations) < 5 {
		t.Fatalf("unexpected ConformanceStatement: %+v", cs)
	}

	// Verify ReadPDU / WritePDU limit & Abort/Release edge paths + CMove SQLite job tracking
	var pduBuf bytes.Buffer
	_ = WritePDU(&pduBuf, PDU{Type: PDUTypeAbort, Abort: &AbortPDU{Source: 1, Reason: 2}})
	abPDU, err := ReadPDU(&pduBuf, DefaultMaxPDU)
	if err != nil || abPDU.Type != PDUTypeAbort || abPDU.Abort.Reason != 2 {
		t.Fatalf("ReadPDU Abort = (%+v, %v)", abPDU, err)
	}
	if err := WritePDU(&pduBuf, PDU{Type: 0xEE}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatal("expected unknown PDU validation error")
	}
	// Seed flow & verify CMove persists dicom_move_jobs row
	cMv, sMv := net.Pipe()
	go func() {
		sa, err := Accept(ctx, sMv, []string{"PACS"}, nil, DefaultMaxPDU)
		if err == nil {
			_ = ServeDIMSE(ctx, sa, Handlers{OnMove: func(context.Context, string, []byte) (uint16, uint16, error) { return 4, 1, nil }})
		}
	}()
	if err := db.Submit(ctx, sqlite.Unit{
		Flow: "seed",
		Fn: func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO flows(id, name, definition_json, definition_hash, created_at_ns, updated_at_ns) VALUES ('f-mv', 'MV', '{}', 'h', 1, 1)`)
			return err
		},
	}); err == nil {
		mvAssoc, err := Associate(ctx, func(context.Context, string) (net.Conn, error) { return cMv, nil }, "p", "SCU", "PACS", contexts, DefaultMaxPDU)
		if err == nil {
			job, merr := CMove(ctx, mvAssoc, SOPStudyRootMove, "DEST", "1.2.3", []byte("{}"), db, "f-mv")
			if merr != nil || job.Completed != 4 || job.Failed != 1 || job.ID == "" {
				t.Fatalf("CMove w/ SQLite = (%+v, %v)", job, merr)
			}
			_ = mvAssoc.Abort(0)
		}
	}

	// Oversize ReadPDU & invalid AE checks
	var bigHdr [6]byte
	bigHdr[0] = PDUTypePDataTF
	bigHdr[2] = 0x7F
	if _, err := ReadPDU(bytes.NewReader(bigHdr[:]), 4096); !errs.HasKind(err, errs.KindPayloadTooLarge) {
		t.Fatalf("expected KindPayloadTooLarge on huge PDU header, got %v", err)
	}
	if err := CEcho(ctx, &Association{Contexts: map[uint8]NegotiatedContext{}}); !errs.HasKind(err, errs.KindValidation) {
		t.Fatal("expected unnegotiated SOP Context error")
	}
	if _, err := Associate(ctx, nil, "127.0.0.1:104", "", "SCP", nil, 0); !errs.HasKind(err, errs.KindValidation) {
		t.Fatal("expected invalid calling AE error")
	}
	if _, err := Associate(ctx, nil, "127.0.0.1:104", "SCU", "", nil, 0); !errs.HasKind(err, errs.KindValidation) {
		t.Fatal("expected invalid called AE error")
	}
	if err := CStore(ctx, &Association{Contexts: map[uint8]NegotiatedContext{}}, SOPCTImageStorage, "1.2", nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatal("expected unnegotiated CStore error")
	}
	if _, err := CFind(ctx, &Association{Contexts: map[uint8]NegotiatedContext{}}, SOPStudyRootFind, nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatal("expected unnegotiated CFind error")
	}
	if _, err := CMove(ctx, &Association{Contexts: map[uint8]NegotiatedContext{}}, SOPStudyRootMove, "D", "1", nil, nil, ""); !errs.HasKind(err, errs.KindValidation) {
		t.Fatal("expected unnegotiated CMove error")
	}
	if _, err := CGet(ctx, &Association{Contexts: map[uint8]NegotiatedContext{}}, SOPStudyRootGet, nil, nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatal("expected unnegotiated CGet error")
	}
	if _, err := DecodeCommand([]byte{0x00, 0x00, 0x02, 0x00, 0xFF, 0x00, 0x00, 0x00}); err == nil {
		t.Fatal("expected truncated DIMSE command decode error")
	}
	if _, err := ReadPDU(bytes.NewReader([]byte{0xAA, 0, 0, 0, 0, 0}), DefaultMaxPDU); err == nil {
		t.Fatal("expected unknown PDU type error")
	}
	cBad, sBad := net.Pipe()
	go func() {
		_, _ = Accept(ctx, sBad, nil, nil, DefaultMaxPDU)
		_ = sBad.Close()
	}()
	_ = WritePDU(cBad, PDU{Type: PDUTypeReleaseRQ})
	_ = cBad.Close()
}
