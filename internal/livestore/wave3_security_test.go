// SPDX-License-Identifier: MPL-2.0

package livestore

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/flows"
	"github.com/pjlammertyn/joy-connect/internal/secrets"
	"github.com/pjlammertyn/joy-connect/internal/store/sqlite"
)

func TestLiveStoreEncryptionAtRestAndLegacyRead(t *testing.T) {
	ctx := context.Background()
	db, err := sqlite.Open(ctx, sqlite.Options{Path: filepath.Join(t.TempDir(), "live.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	st, err := New(db, nil, nil)
	if err != nil {
		t.Fatal(err)
	}

	// Message 1 written unencrypted (legacy row).
	if err := st.RecordReceiptT1(ctx, ReceiptInput{
		FlowID:       "f1",
		MessageID:    1,
		SourceNodeID: "in",
		MessageType:  "ADT^A01",
		InboundType:  "hl7v2",
		RawPayload:   []byte("LEGACY_PLAINTEXT_PHI"),
		SourceMap:    map[string]string{"patient": "LEGACY_NAME"},
		Preset:       flows.PresetDevelopment,
	}); err != nil {
		t.Fatal(err)
	}

	// Enable encryption at rest.
	var mk secrets.MasterKey
	mk.ID = 1
	for i := range mk.Key {
		mk.Key[i] = byte(0x5A + i)
	}
	kr, err := secrets.NewKeyRing(mk)
	if err != nil {
		t.Fatal(err)
	}
	st.SetEncryption(kr, true)

	const secretPayload = "SECRET_HL7_PATIENT_CANARY_42"
	const secretMapVal = "SECRET_MAP_MRN_CANARY_99"
	if err := st.RecordReceiptT1(ctx, ReceiptInput{
		FlowID:       "f1",
		MessageID:    2,
		SourceNodeID: "in",
		MessageType:  "ADT^A01",
		InboundType:  "hl7v2",
		RawPayload:   []byte(secretPayload),
		SourceMap:    map[string]string{"mrn": secretMapVal},
		Preset:       flows.PresetDevelopment,
	}); err != nil {
		t.Fatal(err)
	}

	// Raw DB columns must NOT contain plaintext PHI canaries.
	var rawBlob []byte
	if err := db.Reader().QueryRowContext(ctx,
		`SELECT payload FROM live_content WHERE flow_id='f1' AND message_id=2 AND stage='RAW'`).Scan(&rawBlob); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawBlob), secretPayload) || !strings.HasPrefix(string(rawBlob), liveEncMagic) {
		t.Fatalf("expected encrypted live_content.payload, got %q", string(rawBlob))
	}
	var rawMap string
	if err := db.Reader().QueryRowContext(ctx,
		`SELECT data_json FROM live_maps WHERE flow_id='f1' AND message_id=2 AND map_kind='source'`).Scan(&rawMap); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(rawMap, secretMapVal) || !strings.HasPrefix(rawMap, liveEncTextPrefix) {
		t.Fatalf("expected encrypted live_maps.data_json, got %q", rawMap)
	}

	// Transparent decryption on GetMessageDetail and LoadRawForReprocess.
	det, err := st.GetMessageDetail(ctx, "f1", 2, true)
	if err != nil {
		t.Fatal(err)
	}
	if det.Nodes[0].Content["RAW"].Payload != secretPayload {
		t.Fatalf("decrypted RAW mismatch: %q", det.Nodes[0].Content["RAW"].Payload)
	}
	if det.Nodes[0].Maps["source"]["mrn"] != secretMapVal {
		t.Fatalf("decrypted map mismatch: %+v", det.Nodes[0].Maps["source"])
	}
	_, reRaw, reMap, err := st.LoadRawForReprocess(ctx, "f1", 2)
	if err != nil || string(reRaw) != secretPayload || reMap["mrn"] != secretMapVal {
		t.Fatalf("LoadRawForReprocess mismatch: raw=%q map=%+v err=%v", string(reRaw), reMap, err)
	}

	// Legacy unencrypted row still reads cleanly.
	_, legRaw, legMap, err := st.LoadRawForReprocess(ctx, "f1", 1)
	if err != nil || string(legRaw) != "LEGACY_PLAINTEXT_PHI" || legMap["patient"] != "LEGACY_NAME" {
		t.Fatalf("legacy row read failed: raw=%q map=%+v err=%v", string(legRaw), legMap, err)
	}

	// Nil keyring fails closed when encryption is enabled.
	st.SetEncryption(nil, true)
	if err := st.RecordReceiptT1(ctx, ReceiptInput{
		FlowID:       "f1",
		MessageID:    3,
		SourceNodeID: "in",
		RawPayload:   []byte("nope"),
		Preset:       flows.PresetDevelopment,
	}); err == nil {
		t.Fatal("expected fail-closed error when encryption enabled with nil keyring")
	}
}
