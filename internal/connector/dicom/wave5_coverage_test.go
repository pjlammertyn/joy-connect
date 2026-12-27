// SPDX-License-Identifier: MPL-2.0

package dicom

import (
	"bytes"
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/base64"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	lua "github.com/yuin/gopher-lua"

	"github.com/pjlammertyn/joy-connect/internal/connections"
	dicomdt "github.com/pjlammertyn/joy-connect/internal/datatype/dicom"
	dicomnet "github.com/pjlammertyn/joy-connect/internal/dicom"
	"github.com/pjlammertyn/joy-connect/internal/errs"
	"github.com/pjlammertyn/joy-connect/internal/httpx"
	"github.com/pjlammertyn/joy-connect/internal/script/modules"
)

func TestWave5EncodeDecodeCommitJSONAndHelpers(t *testing.T) {
	req := CommitRequest{
		TransactionUID: "1.2.3.4.5",
		RetrieveAET:    "JOY_PACS",
		ReferencedSOPs: []SOPRef{
			{SOPClassUID: dicomnet.SOPCTImageStorage, SOPInstanceUID: "1.2.3.4.5.1"},
		},
	}
	rawReq, err := EncodeCommitRequestJSON(req)
	if err != nil {
		t.Fatalf("EncodeCommitRequestJSON: %v", err)
	}
	decReq, err := DecodeCommitRequest(rawReq)
	if err != nil {
		t.Fatalf("DecodeCommitRequest: %v", err)
	}
	if decReq.TransactionUID != req.TransactionUID || decReq.RetrieveAET != req.RetrieveAET || len(decReq.ReferencedSOPs) != 1 {
		t.Fatalf("round-trip CommitRequest mismatch: %+v", decReq)
	}
	if _, err := DecodeCommitRequest(nil); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation error for empty commit request, got %v", err)
	}

	res := CommitResult{
		TransactionUID: "1.2.3.4.5",
		RetrieveAET:    "JOY_PACS",
		CommittedSOPs:  []SOPRef{{SOPClassUID: dicomnet.SOPCTImageStorage, SOPInstanceUID: "1.2.3.4.5.1"}},
		FailedSOPs:     []FailedSOPRef{{SOPClassUID: dicomnet.SOPCTImageStorage, SOPInstanceUID: "1.2.3.4.5.2", FailureReason: FailureNoSuchObjectInstance}},
	}
	rawRes, err := EncodeCommitResultJSON(res)
	if err != nil {
		t.Fatalf("EncodeCommitResultJSON: %v", err)
	}
	decRes, err := DecodeCommitResult(rawRes, 0)
	if err != nil {
		t.Fatalf("DecodeCommitResult: %v", err)
	}
	if decRes.EventTypeID != StorageCommitEventFailure || len(decRes.CommittedSOPs) != 1 || len(decRes.FailedSOPs) != 1 {
		t.Fatalf("round-trip CommitResult mismatch: %+v", decRes)
	}
	if _, err := DecodeCommitResult([]byte{0x08, 0x00, 0x99, 0x11, 'U', 'T', 0x00, 0x00}, 0); err == nil {
		t.Fatal("expected error for truncated binary commit result")
	}

	// asFloat64 branches
	if v, ok := asFloat64(float64(1.5)); !ok || v != 1.5 {
		t.Fatalf("asFloat64(float64) failed: %v %v", v, ok)
	}
	if v, ok := asFloat64(int(42)); !ok || v != 42 {
		t.Fatalf("asFloat64(int) failed: %v %v", v, ok)
	}
	if v, ok := asFloat64(int64(99)); !ok || v != 99 {
		t.Fatalf("asFloat64(int64) failed: %v %v", v, ok)
	}
	if v, ok := asFloat64(" 3.25 "); !ok || v != 3.25 {
		t.Fatalf("asFloat64(string) failed: %v %v", v, ok)
	}
	if _, ok := asFloat64("nope"); ok {
		t.Fatal("asFloat64 invalid string should fail")
	}
	if _, ok := asFloat64(true); ok {
		t.Fatal("asFloat64 bool should fail")
	}

	// normalizeVR & writeExpTag (long + short, odd + even)
	if got := normalizeVR("UI"); got != "UI" {
		t.Fatalf("normalizeVR(UI)=%q", got)
	}
	if got := normalizeVR("BAD"); got != "UN" {
		t.Fatalf("normalizeVR(BAD)=%q", got)
	}
	var buf bytes.Buffer
	writeExpTag(&buf, 0x0008, 0x1150, "UT", "abc", ' ') // long VR, odd length
	writeExpTag(&buf, 0x0008, 0x1155, "UI", "1.2", 0x00)
	if buf.Len() == 0 {
		t.Fatal("expected encoded bytes")
	}
}

func TestWave5ParseBinaryElementsDepthEdges(t *testing.T) {
	// 1. Implicit VR unknown tag + UL + PN
	var imp bytes.Buffer
	_ = binary.Write(&imp, binary.LittleEndian, uint16(0x0099))
	_ = binary.Write(&imp, binary.LittleEndian, uint16(0x0010))
	_ = binary.Write(&imp, binary.LittleEndian, uint32(4))
	imp.WriteString("test")
	elems := make(map[string]*dicomdt.ElementJSON)
	if _, err := parseBinaryElementsDepth(imp.Bytes(), true, elems, 0); err != nil {
		t.Fatalf("implicit unknown tag failed: %v", err)
	}
	if elems["00990010"] == nil || elems["00990010"].VR != "UN" {
		t.Fatalf("expected UN VR for unknown implicit tag, got %+v", elems["00990010"])
	}

	// 2. Explicit VR UL and PN
	var exp bytes.Buffer
	_ = binary.Write(&exp, binary.LittleEndian, uint16(0x0008))
	_ = binary.Write(&exp, binary.LittleEndian, uint16(0x0000))
	exp.WriteString("UL")
	_ = binary.Write(&exp, binary.LittleEndian, uint16(4))
	_ = binary.Write(&exp, binary.LittleEndian, uint32(12345))
	writeExpTag(&exp, 0x0010, 0x0010, "PN", "DOE^JANE", ' ')
	elems2 := make(map[string]*dicomdt.ElementJSON)
	if _, err := parseBinaryElementsDepth(exp.Bytes(), false, elems2, 0); err != nil {
		t.Fatalf("explicit UL/PN failed: %v", err)
	}
	if elems2["00080000"] == nil || elems2["00100010"] == nil {
		t.Fatalf("expected UL and PN elements, got %+v", elems2)
	}

	// 3. Truncated long explicit VR header (only 8 bytes)
	var truncLong bytes.Buffer
	_ = binary.Write(&truncLong, binary.LittleEndian, uint16(0x0008))
	_ = binary.Write(&truncLong, binary.LittleEndian, uint16(0x0001))
	truncLong.WriteString("UT")
	_ = binary.Write(&truncLong, binary.LittleEndian, uint16(0))
	if _, err := parseBinaryElementsDepth(truncLong.Bytes(), false, map[string]*dicomdt.ElementJSON{}, 0); err == nil {
		t.Fatal("expected error for truncated long explicit VR")
	}

	// 4. Invalid value length 0xFFFFFFFF for non-SQ
	var badLen bytes.Buffer
	_ = binary.Write(&badLen, binary.LittleEndian, uint16(0x0008))
	_ = binary.Write(&badLen, binary.LittleEndian, uint16(0x0018))
	badLen.WriteString("UI")
	_ = binary.Write(&badLen, binary.LittleEndian, uint16(0xFFFF))
	// Use UT for 32-bit 0xFFFFFFFF
	var badLen32 bytes.Buffer
	_ = binary.Write(&badLen32, binary.LittleEndian, uint16(0x0008))
	_ = binary.Write(&badLen32, binary.LittleEndian, uint16(0x0018))
	badLen32.WriteString("UT")
	_ = binary.Write(&badLen32, binary.LittleEndian, uint16(0))
	_ = binary.Write(&badLen32, binary.LittleEndian, uint32(0xFFFFFFFF))
	if _, err := parseBinaryElementsDepth(badLen32.Bytes(), false, map[string]*dicomdt.ElementJSON{}, 0); err == nil {
		t.Fatal("expected error for invalid 0xFFFFFFFF value length")
	}

	// 5. Truncated SQ item length propagated through parseBinaryElementsDepth
	var badSQ bytes.Buffer
	_ = binary.Write(&badSQ, binary.LittleEndian, uint16(0x0008))
	_ = binary.Write(&badSQ, binary.LittleEndian, uint16(0x1199))
	badSQ.WriteString("SQ")
	_ = binary.Write(&badSQ, binary.LittleEndian, uint16(0))
	_ = binary.Write(&badSQ, binary.LittleEndian, uint32(16))
	_ = binary.Write(&badSQ, binary.LittleEndian, uint16(0xFFFE))
	_ = binary.Write(&badSQ, binary.LittleEndian, uint16(0xE000))
	_ = binary.Write(&badSQ, binary.LittleEndian, uint32(999))
	if _, err := parseBinaryElementsDepth(badSQ.Bytes(), false, map[string]*dicomdt.ElementJSON{}, 0); err == nil {
		t.Fatal("expected error for truncated SQ item")
	}
	_ = badLen
}

func TestWave5STOWListenerAuthenticate(t *testing.T) {
	basicOK := "Basic " + base64.StdEncoding.EncodeToString([]byte("u:p"))
	basicWrong := "Basic " + base64.StdEncoding.EncodeToString([]byte("u:wrong"))
	cases := []struct {
		name  string
		ac    *httpx.AuthConfig
		authz string
		want  bool
	}{
		{"nil_auth", nil, "", true},
		{"none", &httpx.AuthConfig{Type: httpx.AuthNone}, "", true},
		{"bearer_empty", &httpx.AuthConfig{Type: httpx.AuthBearer}, "Bearer x", false},
		{"bearer_no_prefix", &httpx.AuthConfig{Type: httpx.AuthBearer, Token: "t"}, "t", false},
		{"bearer_wrong", &httpx.AuthConfig{Type: httpx.AuthBearer, Token: "t"}, "Bearer bad", false},
		{"bearer_ok", &httpx.AuthConfig{Type: httpx.AuthBearer, Token: "t"}, "Bearer t", true},
		{"basic_empty_user", &httpx.AuthConfig{Type: httpx.AuthBasic, Password: "p"}, basicOK, false},
		{"basic_empty_pass", &httpx.AuthConfig{Type: httpx.AuthBasic, Username: "u"}, basicOK, false},
		{"basic_no_prefix", &httpx.AuthConfig{Type: httpx.AuthBasic, Username: "u", Password: "p"}, "Bearer x", false},
		{"basic_bad_b64", &httpx.AuthConfig{Type: httpx.AuthBasic, Username: "u", Password: "p"}, "Basic !!!", false},
		{"basic_wrong", &httpx.AuthConfig{Type: httpx.AuthBasic, Username: "u", Password: "p"}, basicWrong, false},
		{"basic_ok", &httpx.AuthConfig{Type: httpx.AuthBasic, Username: "u", Password: "p"}, basicOK, true},
		{"unknown", &httpx.AuthConfig{Type: httpx.AuthType("other")}, "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := NewSTOWListener(STOWListenerConfig{AuthConfig: tc.ac}, nil, nil)
			r := httptest.NewRequest(http.MethodPost, "/studies", nil)
			if tc.authz != "" {
				r.Header.Set("Authorization", tc.authz)
			}
			if got := l.authenticate(r); got != tc.want {
				t.Fatalf("authenticate() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestWave5VerifyInstanceAndNilStores(t *testing.T) {
	ctx := context.Background()
	db, _, _ := openTestNServicesDB(t)
	seedTestFlowRow(t, db, "f1")

	// Nil clock constructors
	_ = NewMPPSStore(db, nil)
	cs := NewStorageCommitmentStore(db, nil)

	// Nil store guards
	var nilCS *StorageCommitmentStore
	if err := nilCS.RecordStoredInstance(ctx, "f1", "1.2", "1.3", "", "", ""); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation for nil store RecordStoredInstance, got %v", err)
	}
	if _, err := nilCS.GetTransaction(ctx, "1.2"); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation for nil store GetTransaction, got %v", err)
	}
	if err := cs.RecordStoredInstance(ctx, "f1", "", "1.3", "", "", ""); !errs.HasKind(err, errs.KindValidation) {
		t.Fatalf("expected validation for empty sopClassUID, got %v", err)
	}

	// Empty SOPRef
	if ok, reason, err := cs.verifyInstance(ctx, "f1", SOPRef{}, nil); err != nil || ok || reason != FailureNoSuchObjectInstance {
		t.Fatalf("empty SOPRef: ok=%v reason=0x%04X err=%v", ok, reason, err)
	}

	// Record instance with wrong class -> FailureClassInstanceConflict
	if err := cs.RecordStoredInstance(ctx, "f1", dicomnet.SOPCTImageStorage, "1.2.3.10", "", "", "AE"); err != nil {
		t.Fatal(err)
	}
	if ok, reason, err := cs.verifyInstance(ctx, "f1", SOPRef{SOPClassUID: "1.2.3.999", SOPInstanceUID: "1.2.3.10"}, nil); err != nil || ok || reason != FailureClassInstanceConflict {
		t.Fatalf("expected class conflict, got ok=%v reason=0x%04X err=%v", ok, reason, err)
	}
	// Empty flowID lookup finds the stored instance
	if ok, _, err := cs.verifyInstance(ctx, "", SOPRef{SOPClassUID: dicomnet.SOPCTImageStorage, SOPInstanceUID: "1.2.3.10"}, nil); err != nil || !ok {
		t.Fatalf("expected match with empty flowID, got ok=%v err=%v", ok, err)
	}

	// Missing blob SHA -> FailureNoSuchObjectInstance
	if err := cs.RecordStoredInstance(ctx, "f1", dicomnet.SOPCTImageStorage, "1.2.3.11", "deadbeef", "", "AE"); err != nil {
		t.Fatal(err)
	}
	if ok, reason, err := cs.verifyInstance(ctx, "f1", SOPRef{SOPClassUID: dicomnet.SOPCTImageStorage, SOPInstanceUID: "1.2.3.11"}, nil); err != nil || ok || reason != FailureNoSuchObjectInstance {
		t.Fatalf("expected missing blob failure, got ok=%v reason=0x%04X err=%v", ok, reason, err)
	}

	// Missing parquet file -> FailureNoSuchObjectInstance
	if err := cs.RecordStoredInstance(ctx, "f1", dicomnet.SOPCTImageStorage, "1.2.3.12", "", "pq-missing", "AE"); err != nil {
		t.Fatal(err)
	}
	if ok, reason, err := cs.verifyInstance(ctx, "f1", SOPRef{SOPClassUID: dicomnet.SOPCTImageStorage, SOPInstanceUID: "1.2.3.12"}, nil); err != nil || ok || reason != FailureNoSuchObjectInstance {
		t.Fatalf("expected missing parquet failure, got ok=%v reason=0x%04X err=%v", ok, reason, err)
	}

	// Extra verifier fallback when not in DB
	called := false
	ok, reason, err := cs.verifyInstance(ctx, "f1", SOPRef{SOPClassUID: dicomnet.SOPCTImageStorage, SOPInstanceUID: "1.2.3.99"}, func(context.Context, SOPRef) (bool, uint16) {
		called = true
		return true, 0
	})
	if err != nil || !called || !ok || reason != 0 {
		t.Fatalf("extra verifier failed: called=%v ok=%v reason=0x%04X err=%v", called, ok, reason, err)
	}

	// Extra nil verifier when not in DB
	if ok, reason, err := cs.verifyInstance(ctx, "f1", SOPRef{SOPClassUID: dicomnet.SOPCTImageStorage, SOPInstanceUID: "1.2.3.100"}, nil); err != nil || ok || reason != FailureNoSuchObjectInstance {
		t.Fatalf("expected no such instance, got ok=%v reason=0x%04X err=%v", ok, reason, err)
	}
}

func TestWave5SendRawLuaErrorsAndServeConnTLS(t *testing.T) {
	ctx := context.Background()

	// SendRaw with default sopClassUID & sopInstanceUID hitting dial error
	snd := NewSender(SenderConfig{
		CallingAE: "SCU",
		CalledAE:  "SCP",
		Addr:      "ignored",
		Dial: func(context.Context, string) (net.Conn, error) {
			return nil, errs.New(errs.KindBusy, "dial", "refused")
		},
	}, nil)
	if err := snd.SendRaw(ctx, "", "", []byte{1}); !errs.HasKind(err, errs.KindBusy) {
		t.Fatalf("expected dial error from SendRaw, got %v", err)
	}

	// ServeConn TLS handshake failure on closed peer
	scp := NewSCP(SCPConfig{TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}, nil)
	c, s := net.Pipe()
	_ = s.Close()
	if err := scp.ServeConn(ctx, c, nil, nil); err == nil {
		t.Fatal("expected TLS handshake error")
	}

	// NewLuaInstaller error paths (nil connections, wrong profile kind, unsupported mpps action, bad deidentify JSON)
	db, _, clk := openTestNServicesDB(t)
	seedTestFlowRow(t, db, "f1")
	cStore, _ := connections.NewStore(db, nil, nil)
	_, _ = cStore.UpsertProfile(ctx, connections.Profile{
		Name:    "http-prof",
		Kind:    connections.KindHTTP,
		Enabled: true,
		Config:  map[string]any{"base_url": "https://example.org"},
	})
	g, _ := cStore.UpsertGrant(ctx, "f1", "http-prof", []string{"c_echo", "c_find", "worklist", "storage_commit", "mpps"})
	_, _ = cStore.ApproveGrant(ctx, g.ID, "admin")

	// Also seed a valid dicom_ae profile pointing to a failing dialer
	_, _ = cStore.UpsertProfile(ctx, connections.Profile{
		Name:    "ae-bad",
		Kind:    connections.KindDICOMAE,
		Enabled: true,
		Config:  map[string]any{"ae_title": "SCP", "host": "127.0.0.1", "port": float64(11112)},
	})
	g2, _ := cStore.UpsertGrant(ctx, "f1", "ae-bad", []string{"c_echo", "c_find", "worklist", "storage_commit", "mpps"})
	_, _ = cStore.ApproveGrant(ctx, g2.ID, "admin")

	L := lua.NewState()
	defer L.Close()
	instNil := NewLuaInstaller(LuaDeps{Clock: clk})
	envNil := L.NewTable()
	instNil(L, envNil, "f1", modules.NewCallBudget(true, clk))
	L.SetGlobal("envNil", envNil)
	if err := L.DoString(`
		local ok, err = envNil.dicom.echo("x"); assert(not ok and string.find(err, "not configured") ~= nil)
		local r, err2 = envNil.dicom.find("x", "{}"); assert(r == nil and err2 ~= nil)
		local r3, err3 = envNil.dicom.worklist("x", "{}"); assert(r3 == nil and err3 ~= nil)
		local r4, err4 = envNil.dicom.commit_request("x", "{}"); assert(r4 == nil and err4 ~= nil)
		local r5, err5 = envNil.dicom.mpps_event("x", "create", "", "{}"); assert(r5 == nil and err5 ~= nil)
		local r6, err6 = envNil.dicom.deidentify("{bad-json"); assert(r6 == nil and err6 ~= nil)
		local uid = envNil.dicom.uid(); assert(#uid > 0)
	`); err != nil {
		t.Fatalf("lua nil-store error paths failed: %v", err)
	}

	inst := NewLuaInstaller(LuaDeps{
		Connections: cStore,
		Clock:       clk,
		Dial: func(context.Context, string) (net.Conn, error) {
			return nil, errs.New(errs.KindBusy, "dial", "refused")
		},
	})
	env := L.NewTable()
	inst(L, env, "f1", modules.NewCallBudget(true, clk))
	L.SetGlobal("env", env)
	if err := L.DoString(`
		local ok, err = env.dicom.echo("http-prof"); assert(not ok and string.find(err, "not a dicom_ae") ~= nil)
		local ok2, err2 = env.dicom.echo("ae-bad"); assert(not ok and err2 ~= nil)
		local r, err3 = env.dicom.find("ae-bad", "{}"); assert(r == nil and err3 ~= nil)
		local r4, err4 = env.dicom.worklist("ae-bad", "{}"); assert(r4 == nil and err4 ~= nil)
		local r5, err5 = env.dicom.commit_request("ae-bad", {{sop_class_uid="1.2", sop_instance_uid="1.3"}}, {transaction_uid="1.9", wait=false}); assert(r5 == nil and err5 ~= nil)
		local r6, err6 = env.dicom.mpps_event("ae-bad", "bogus", "", "{}"); assert(r6 == nil and string.find(err6, "unsupported mpps action") ~= nil)
		local r7, err7 = env.dicom.mpps_event("ae-bad", "create", "1.2.3", "{}"); assert(r7 == nil and err7 ~= nil)
		local ok3, err8 = env.dicom.mpps_event("ae-bad", "set", "1.2.3", "{}"); assert(not ok3 and err8 ~= nil)
	`); err != nil {
		t.Fatalf("lua dicom_ae error paths failed: %v", err)
	}

	_ = sql.ErrNoRows
}
