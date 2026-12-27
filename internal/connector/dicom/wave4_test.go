// SPDX-License-Identifier: MPL-2.0

package dicom

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	dicomdt "github.com/pjlammertyn/joy-connect/internal/datatype/dicom"
	dicomnet "github.com/pjlammertyn/joy-connect/internal/dicom"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/httpx"
)

func TestWave4BinaryRecursionAndUndefinedSQItems(t *testing.T) {
	// 1. Recursion depth > 32 rejected in parseBinaryElements.
	var deep bytes.Buffer
	for i := 0; i < 36; i++ {
		deep.Write([]byte{0x08, 0x00, 0x99, 0x11, 'S', 'Q', 0x00, 0x00})
		_ = binary.Write(&deep, binary.LittleEndian, uint32(0xFFFFFFFF))
		_ = binary.Write(&deep, binary.LittleEndian, uint16(0xFFFE))
		_ = binary.Write(&deep, binary.LittleEndian, uint16(0xE000))
		_ = binary.Write(&deep, binary.LittleEndian, uint32(0xFFFFFFFF))
	}
	if _, err := DecodeDatasetDocument(deep.Bytes(), dicomnet.TSExplicitVRLE); err == nil {
		t.Fatal("expected recursion depth error in DecodeDatasetDocument")
	}

	// 2. EncodeDocumentExplicitLE stops cleanly on deeply nested doc (> 32).
	cur := map[string]any{"00081150": map[string]any{"vr": "UI", "Value": []any{"1.2.3"}}}
	for i := 0; i < 40; i++ {
		cur = map[string]any{"00081199": map[string]any{"vr": "SQ", "Value": []any{cur}}}
	}
	d := mapToDoc(cur)
	_ = EncodeDocumentExplicitLE(d) // must not stack overflow

	// 3. Multiple undefined-length SQ items are ALL preserved (consumed offset fix).
	var sq bytes.Buffer
	sq.Write([]byte{0x08, 0x00, 0x99, 0x11, 'S', 'Q', 0x00, 0x00})
	_ = binary.Write(&sq, binary.LittleEndian, uint32(0xFFFFFFFF))
	for _, uid := range []string{"1.2.3.4", "1.2.3.5"} {
		_ = binary.Write(&sq, binary.LittleEndian, uint16(0xFFFE))
		_ = binary.Write(&sq, binary.LittleEndian, uint16(0xE000))
		_ = binary.Write(&sq, binary.LittleEndian, uint32(0xFFFFFFFF))
		writeExpTag(&sq, 0x0008, 0x1155, "UI", uid, 0x00)
		_ = binary.Write(&sq, binary.LittleEndian, uint16(0xFFFE))
		_ = binary.Write(&sq, binary.LittleEndian, uint16(0xE00D))
		_ = binary.Write(&sq, binary.LittleEndian, uint32(0))
	}
	_ = binary.Write(&sq, binary.LittleEndian, uint16(0xFFFE))
	_ = binary.Write(&sq, binary.LittleEndian, uint16(0xE0DD))
	_ = binary.Write(&sq, binary.LittleEndian, uint32(0))

	parsed, err := DecodeDatasetDocument(sq.Bytes(), dicomnet.TSExplicitVRLE)
	if err != nil {
		t.Fatalf("DecodeDatasetDocument undefined SQ items failed: %v", err)
	}
	refs := extractSOPSequence(parsed, "00081199")
	if len(refs) != 2 || refs[0].SOPInstanceUID != "1.2.3.4" || refs[1].SOPInstanceUID != "1.2.3.5" {
		t.Fatalf("expected 2 preserved undefined-length SQ items, got %+v", refs)
	}
}

func TestWave4DICOMwebValidationAndAuth(t *testing.T) {
	_, blobs, _ := openTestNServicesDB(t)
	cli := httpx.NewClient(httpx.ClientOptions{
		Egress: httpx.EgressPolicy{AllowAnyPublic: true},
	})
	dw := NewDICOMwebClient("https://pacs.example.org/dicom-web", cli, blobs)

	if _, err := dw.STOW(context.Background(), "../evil", [][]byte{[]byte("x")}, false); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected invalid UID error in STOW, got %v", err)
	}
	if _, err := dw.QIDO(context.Background(), "studies/../../admin", nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected invalid QIDO level error, got %v", err)
	}
	if _, err := dw.WADOInstance(context.Background(), "1.2.3", "", "", "bad\r\nHeader: x"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected invalid transferSyntax UID error, got %v", err)
	}
	if _, err := dw.WADOMetadata(context.Background(), "1.2.3", "../4", ""); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected invalid seriesUID error, got %v", err)
	}

	// STOWListener enforces AuthConfig and rejects invalid studyUID.
	lis := NewSTOWListener(STOWListenerConfig{
		MaxTotalRequestBytes: 1024,
		AuthConfig:           &httpx.AuthConfig{Type: httpx.AuthBearer, Token: "stow-tok"},
	}, blobs, nil)

	recUnauth := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/studies/1.2.3", nil)
	req.Header.Set("Content-Type", `multipart/related; type="application/dicom"; boundary="b"`)
	lis.ServeHTTP(recUnauth, req)
	if recUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 from STOWListener without bearer token, got %d", recUnauth.Code)
	}

	recBadUID := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodPost, "/studies/not-a-uid!", nil)
	req2.Header.Set("Authorization", "Bearer stow-tok")
	req2.Header.Set("Content-Type", `multipart/related; type="application/dicom"; boundary="b"`)
	lis.ServeHTTP(recBadUID, req2)
	if recBadUID.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid studyUID in STOWListener, got %d", recBadUID.Code)
	}
}

func TestWave4SCPAllowedCallingAEsAndMPPSGuards(t *testing.T) {
	// SCP rejects calling AE not in AllowedCallingAEs.
	cSrv, cCli := net.Pipe()
	defer cSrv.Close()
	defer cCli.Close()
	scp := NewSCP(SCPConfig{
		CalledAEs:         []string{"JOY_SCP"},
		AllowedCallingAEs: []string{"ALLOWED_SCU"},
	}, nil)
	done := make(chan error, 1)
	go func() {
		done <- scp.ServeConn(context.Background(), cSrv, nil, nil)
	}()
	assoc, err := dicomnet.Associate(context.Background(), func(context.Context, string) (net.Conn, error) {
		return cCli, nil
	}, "pipe", "EVIL_SCU", "JOY_SCP", []dicomnet.PresentationContextSpec{{
		ID: 1, AbstractSyntax: dicomnet.SOPVerification, TransferSyntaxes: []string{dicomnet.TSExplicitVRLE},
	}}, 65536)
	if err == nil {
		_, _, _, _ = assoc.ReceiveMessage()
		srvErr := <-done
		if !errs.HasKind(srvErr, errs.KindForbidden) {
			t.Fatalf("expected KindForbidden for disallowed CallingAE, got %v", srvErr)
		}
	} else {
		<-done
	}

	// MPPSStore.HandleSet rejects mismatched callingAE and PatientID/AccessionNumber mutation.
	db, _, clk := openTestNServicesDB(t)
	seedTestFlowRow(t, db, "f1")
	store := NewMPPSStore(db, clk)

	createDoc := dicomdt.NewDocument(dicomnet.TSExplicitVRLE)
	createDoc.Strict = false
	_ = createDoc.Set("PatientID", "P123")
	_ = createDoc.Set("AccessionNumber", "ACC1")
	_ = createDoc.Set("PerformedProcedureStepStatus", MPPSStatusInProgress)
	ev, status, err := store.HandleCreate(context.Background(), "f1", "MOD_A", "1.2.3.4.5", EncodeDocumentExplicitLE(createDoc))
	if err != nil || status != dicomnet.StatusSuccess {
		t.Fatalf("HandleCreate: %v status=0x%04X", err, status)
	}

	// Different calling AE rejected
	modDoc := dicomdt.NewDocument(dicomnet.TSExplicitVRLE)
	modDoc.Strict = false
	_ = modDoc.Set("PerformedProcedureStepStatus", MPPSStatusCompleted)
	if _, _, err := store.HandleSet(context.Background(), "f1", "MOD_B", ev.SOPInstanceUID, EncodeDocumentExplicitLE(modDoc)); !errs.HasKind(err, errs.KindForbidden) {
		t.Fatalf("expected KindForbidden on mismatched callingAE, got %v", err)
	}

	// PatientID mutation rejected
	modPID := dicomdt.NewDocument(dicomnet.TSExplicitVRLE)
	modPID.Strict = false
	_ = modPID.Set("PatientID", "P999")
	if _, _, err := store.HandleSet(context.Background(), "f1", "MOD_A", ev.SOPInstanceUID, EncodeDocumentExplicitLE(modPID)); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected KindValidation on PatientID mutation, got %v", err)
	}

	// AccessionNumber mutation rejected
	modAcc := dicomdt.NewDocument(dicomnet.TSExplicitVRLE)
	modAcc.Strict = false
	_ = modAcc.Set("AccessionNumber", "ACC999")
	if _, _, err := store.HandleSet(context.Background(), "f1", "MOD_A", ev.SOPInstanceUID, EncodeDocumentExplicitLE(modAcc)); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected KindValidation on AccessionNumber mutation, got %v", err)
	}
}
