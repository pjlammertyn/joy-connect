// SPDX-License-Identifier: MPL-2.0

package hl7v2

import (
	"errors"
	"fmt"
	"math/rand"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/datatype"
)

const vectorMsgA = "MSH|^~\\&|SENDAPP|SENDFAC|RECVAPP|RECVFAC|20240102030405||ADT^A01^ADT_A01|MSG00001|P|2.5.1\r" +
	"EVN|A01|20240102030405\r" +
	"PID|1||12345^^^HOSP^MR~99999^^^NATL^NI||Doe^John^Q||19800229|M|||1 Main St^^Antwerp^^2000^BE||+32 3 555 0100\r" +
	"PV1|1|I|WARD1^101^A\r"

func TestGoldenVectorA(t *testing.T) {
	m, err := Parse([]byte(vectorMsgA), ParseOptions{})
	if err != nil {
		t.Fatalf("Parse vector A failed: %v", err)
	}
	if len(m.Warnings()) != 0 {
		t.Fatalf("expected 0 warnings, got %+v", m.Warnings())
	}

	checks := []struct {
		path string
		want string
		ok   bool
	}{
		{"MSH.1", "|", true},
		{"MSH.2", `^~\&`, true},
		{"MSH.3", "SENDAPP", true},
		{"MSH.9", "ADT^A01^ADT_A01", true},
		{"MSH.9.2", "A01", true},
		{"MSH.10", "MSG00001", true},
		{"MSH.12", "2.5.1", true},
		{"PID.2", "", true},
		{"PID.3", "12345^^^HOSP^MR", true},
		{"PID.3[2].1", "99999", true},
		{"PID.3[2].4", "NATL", true},
		{"PID.5.2", "John", true},
		{"PID.7", "19800229", true},
		{"PID.11.3", "Antwerp", true},
		{"PID.13", "+32 3 555 0100", true},
		{"PID.40", "", false},
		{"OBX", "", false},
	}
	for _, tc := range checks {
		got, ok := m.Get(tc.path)
		if got != tc.want || ok != tc.ok {
			t.Errorf("Get(%q) = (%q, %v), want (%q, %v)", tc.path, got, ok, tc.want, tc.ok)
		}
	}

	if got := m.Count("PID.3"); got != 2 {
		t.Errorf("Count(PID.3) = %d, want 2", got)
	}
	if got := m.Count("OBX"); got != 0 {
		t.Errorf("Count(OBX) = %d, want 0", got)
	}

	info := m.Info()
	if info.MessageType != "ADT" || info.TriggerEvent != "A01" || info.Structure != "ADT_A01" ||
		info.ControlID != "MSG00001" || info.Version != "2.5.1" || info.ProcessingID != "P" ||
		info.SendingApp != "SENDAPP" {
		t.Fatalf("unexpected Info(): %+v", info)
	}

	// Default 10 metadata columns
	meta := ExtractDefaultMetadata(m)
	if meta["patient_id"] != "12345" || meta["message_control_id"] != "MSG00001" ||
		meta["sending_application"] != "SENDAPP" || meta["receiving_facility"] != "RECVFAC" {
		t.Fatalf("unexpected default metadata: %+v", meta)
	}
}

func TestMutationVectors(t *testing.T) {
	t.Run("pad components and fields", func(t *testing.T) {
		m, err := Parse([]byte("MSH|^~\\&\rPID|1\r"), ParseOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if err := m.Set("PID.5.2", "John"); err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(m.String(), "PID|1||||^John\r") {
			t.Fatalf("got %q", m.String())
		}
	})

	t.Run("add repetition", func(t *testing.T) {
		m, err := Parse([]byte("MSH|^~\\&\rPID|1||A\r"), ParseOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if err := m.Set("PID.3[2]", "X"); err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(m.String(), "PID|1||A~X\r") {
			t.Fatalf("got %q", m.String())
		}
	})

	t.Run("escape and newline round-trip", func(t *testing.T) {
		m, err := Parse([]byte("MSH|^~\\&\rNTE|1\r"), ParseOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if err := m.Set("NTE.3", "a|b^c"); err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(m.String(), `NTE|1||a\F\b\S\c`+"\r") {
			t.Fatalf("got %q", m.String())
		}
		if v, ok := m.Get("NTE.3"); !ok || v != "a|b^c" {
			t.Fatalf("Get(NTE.3) = (%q, %v)", v, ok)
		}
		if err := m.Set("NTE.3", "l1\nl2"); err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(m.String(), `NTE|1||l1\.br\l2`+"\r") {
			t.Fatalf("got %q", m.String())
		}
		if v, ok := m.Get("NTE.3"); !ok || v != "l1\nl2" {
			t.Fatalf("Get(NTE.3) = (%q, %v)", v, ok)
		}
	})

	t.Run("explicit HL7 null", func(t *testing.T) {
		raw := "MSH|^~\\&\rPID|1||\"\"\r"
		m, err := Parse([]byte(raw), ParseOptions{})
		if err != nil {
			t.Fatal(err)
		}
		v, ok := m.Get("PID.3")
		if v != "" || !ok {
			t.Fatalf("Get(PID.3) = (%q, %v), want (\"\", true)", v, ok)
		}
		if !m.IsNull("PID.3") {
			t.Fatal("expected IsNull(PID.3) == true")
		}
		if got := m.String(); got != raw {
			t.Fatalf("Serialize changed: got %q, want %q", got, raw)
		}
	})

	t.Run("delete rep, delete field wildcard, remove segment, read-only & missing", func(t *testing.T) {
		m1, _ := Parse([]byte(vectorMsgA), ParseOptions{})
		if err := m1.Delete("PID.3[2]"); err != nil {
			t.Fatal(err)
		}
		if v, _ := m1.Get("PID.3"); v != "12345^^^HOSP^MR" || m1.Count("PID.3") != 1 {
			t.Fatalf("after Delete(PID.3[2]): %q count=%d", v, m1.Count("PID.3"))
		}

		m2, _ := Parse([]byte(vectorMsgA), ParseOptions{})
		if err := m2.Delete("PID.3[*]"); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(m2.String(), "PID|1||||Doe^John^Q") {
			t.Fatalf("after Delete(PID.3[*]): %q", m2.String())
		}

		m3, _ := Parse([]byte(vectorMsgA), ParseOptions{})
		if err := m3.RemoveSegment("EVN", 1); err != nil {
			t.Fatal(err)
		}
		if m3.Count("EVN") != 0 {
			t.Fatal("expected EVN removed")
		}
		if err := m3.Set("MSH.1", "#"); !errors.Is(err, ErrReadOnlyPath) {
			t.Fatalf("expected ErrReadOnlyPath, got %v", err)
		}
		if err := m3.Set("PID[2].5", "X"); !errors.Is(err, ErrSegmentNotFound) {
			t.Fatalf("expected ErrSegmentNotFound, got %v", err)
		}
	})
}

func TestEscapeVectorsAndCustomDelimiters(t *testing.T) {
	raw := "MSH|^~\\&\rNTE|1||O\\S\\Brien|a\\X4142\\b|a\\Q\\b|trailing\\|l1\\.br\\l2|\\H\\bold\\N\\\r"
	m, err := Parse([]byte(raw), ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := m.Get("NTE.3"); v != "O^Brien" {
		t.Errorf("NTE.3 = %q", v)
	}
	if v, _ := m.Get("NTE.4"); v != "aABb" {
		t.Errorf("NTE.4 = %q", v)
	}
	if v, _ := m.Get("NTE.5"); v != `a\Q\b` {
		t.Errorf("NTE.5 = %q", v)
	}
	if v, _ := m.Get("NTE.6"); v != `trailing\` {
		t.Errorf("NTE.6 = %q", v)
	}
	if v, _ := m.Get("NTE.7"); v != "l1\nl2" {
		t.Errorf("NTE.7 = %q", v)
	}
	if v, _ := m.Get("NTE.8"); v != `\H\bold\N\` {
		t.Errorf("NTE.8 = %q", v)
	}
	hasBad := false
	for _, w := range m.Warnings() {
		if w.Code == WarnBadEscape {
			hasBad = true
		}
	}
	if !hasBad {
		t.Errorf("expected %s warning, got %+v", WarnBadEscape, m.Warnings())
	}

	// Custom delimiters: F='#', C='$', R='*', E='!', T='\'
	customRaw := "MSH#$*!\\#SEND$1#FAC#RECV#RF#20240102030405##ADT$A01$ADT_A01#ID1#P#2.5.1\rPID#1##ID1*ID2#O!S!Brien$John\r"
	cm, err := Parse([]byte(customRaw), ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := cm.Get("MSH.1"); v != "#" {
		t.Errorf("custom MSH.1 = %q", v)
	}
	if v, _ := cm.Get("MSH.9.2"); v != "A01" {
		t.Errorf("custom MSH.9.2 = %q", v)
	}
	if v, _ := cm.Get("PID.3[2]"); v != "ID2" {
		t.Errorf("custom PID.3[2] = %q", v)
	}
	if v, _ := cm.Get("PID.4.1"); v != "O$Brien" {
		t.Errorf("custom PID.4.1 = %q", v)
	}
}

func TestACKAndFallbackNAK(t *testing.T) {
	orig, err := Parse([]byte(vectorMsgA), ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	fixedTime := time.Date(2024, 1, 2, 3, 4, 6, 0, time.UTC)
	fixedID := func() string { return "ACK0000000000000001" }

	aa, err := BuildACK(orig, AckOptions{
		Mode:      AckOriginal,
		Code:      AckAA,
		Now:       func() time.Time { return fixedTime },
		ControlID: fixedID,
	})
	if err != nil {
		t.Fatal(err)
	}
	wantAA := "MSH|^~\\&|RECVAPP|RECVFAC|SENDAPP|SENDFAC|20240102030406||ACK^A01^ACK|ACK0000000000000001|P|2.5.1\r" +
		"MSA|AA|MSG00001\r"
	if aa.String() != wantAA {
		t.Fatalf("AA ACK mismatch:\ngot:  %q\nwant: %q", aa.String(), wantAA)
	}

	ae, err := BuildACK(orig, AckOptions{
		Mode:      AckOriginal,
		Code:      AckAE,
		Text:      "bad thing",
		Now:       func() time.Time { return fixedTime },
		ControlID: fixedID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := ae.Get("MSA.1"); v != "AE" {
		t.Errorf("MSA.1 = %q", v)
	}
	if v, _ := ae.Get("MSA.3"); v != "bad thing" {
		t.Errorf("MSA.3 = %q", v)
	}
	if ae.Count("ERR") != 1 {
		t.Fatalf("expected ERR segment on AE with text")
	}

	if _, err := BuildACK(orig, AckOptions{Mode: AckOriginal, Code: AckCA}); !errors.Is(err, ErrInvalidAckCode) {
		t.Fatalf("expected ErrInvalidAckCode, got %v", err)
	}

	nak := BuildFallbackNAK([]byte("GARBAGE\rMSH|^~\\&|A|B|C|D|2024||ADT^A01|CTRL99|P|2.5.1"), errors.New("bad frame"), AckOptions{
		Now:       func() time.Time { return fixedTime },
		ControlID: fixedID,
	})
	if v, _ := nak.Get("MSA.1"); v != "AR" {
		t.Errorf("NAK MSA.1 = %q", v)
	}
	if v, _ := nak.Get("MSA.2"); v != "CTRL99" {
		t.Errorf("NAK MSA.2 = %q", v)
	}
}

func TestTSVectors(t *testing.T) {
	valid := []struct {
		in   string
		prec Precision
		zone bool
	}{
		{"2024", PrecisionYear, false},
		{"202401", PrecisionMonth, false},
		{"20240102", PrecisionDay, false},
		{"2024010203", PrecisionHour, false},
		{"202401020304", PrecisionMinute, false},
		{"20240102030405", PrecisionSecond, false},
		{"20240102030405.1234", PrecisionFraction4, false},
		{"20240102030405+0100", PrecisionSecond, true},
		{"20240229", PrecisionDay, false},
	}
	for _, tc := range valid {
		ts, err := ParseTS(tc.in, time.UTC)
		if err != nil {
			t.Errorf("ParseTS(%q) unexpected error: %v", tc.in, err)
			continue
		}
		if ts.Precision != tc.prec || ts.HasZone != tc.zone {
			t.Errorf("ParseTS(%q) = (prec=%v, zone=%v), want (%v, %v)", tc.in, ts.Precision, ts.HasZone, tc.prec, tc.zone)
		}
		if ts.String() != tc.in {
			t.Errorf("TS.String() = %q, want %q", ts.String(), tc.in)
		}
	}
	for _, bad := range []string{"20230229", "2024022", "20241301", "20240101+9900"} {
		if _, err := ParseTS(bad, time.UTC); err == nil {
			t.Errorf("ParseTS(%q) expected error, got nil", bad)
		}
	}
	if _, err := ParseTS("", time.UTC); !errors.Is(err, ErrEmptyTS) {
		t.Errorf("empty TS should return ErrEmptyTS, got %v", err)
	}
}

func TestLeniencyAndLossless(t *testing.T) {
	hasWarn := func(m *Message, code string) bool {
		for _, w := range m.Warnings() {
			if w.Code == code {
				return true
			}
		}
		return false
	}

	// Mixed terminators + BOM + leading garbage + empty line + missing final terminator
	raw := "\xEF\xBB\xBFjunk line\rMSH|^~\\|SEND|F\r\nPID|1\n\nNTE|1||line1\nline2"
	m, err := Parse([]byte(raw), ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range []string{WarnBOM, WarnLeadingGarbage, WarnShortEncodingChars, WarnMixedTerminators, WarnEmptySegment, WarnBadSegmentName, WarnNoFinalTerminator} {
		if !hasWarn(m, code) {
			t.Errorf("expected warning %s in %+v", code, m.Warnings())
		}
	}
	if v, _ := m.Get("NTE.3"); v != "line1\nline2" {
		t.Errorf("embedded newline NTE.3 = %q", v)
	}
	if got := string(m.SerializeWithOptions(SerializeOptions{PreserveTerminators: true})); got != raw {
		t.Fatalf("lossless PreserveTerminators mismatch:\ngot:  %q\nwant: %q", got, raw)
	}
}

func TestBatchEachDocumentConcurrencyAndProperties(t *testing.T) {
	batchRaw := "FHS|^~\\&\rBHS|^~\\&\r" + vectorMsgA + "MSH|^~\\&|A|B|C|D|20240101||ACK|M2|P|2.5.1\rMSA|AA|MSG1\rBTS|2\rFTS|1\r"
	msgs, err := ParseBatch([]byte(batchRaw), ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(msgs) != 2 {
		t.Fatalf("expected 2 messages in batch, got %d", len(msgs))
	}

	// Document adapter + Each + AddSegment
	doc := msgs[0].AsDocument()
	if doc.Type() != datatype.TypeHL7v2 {
		t.Fatalf("doc.Type() = %q", doc.Type())
	}
	if err := msgs[0].AddSegment("OBX|1|NM|CODE^Desc||42|mg", "PID"); err != nil {
		t.Fatal(err)
	}
	if err := msgs[0].AddSegment("OBX|2|NM|CODE2^Desc2||99|mg", "OBX[1]"); err != nil {
		t.Fatal(err)
	}
	vals := doc.GetAll("OBX[*].5")
	if len(vals) != 2 || vals[0] != "42" || vals[1] != "99" {
		t.Fatalf("GetAll(OBX[*].5) = %+v", vals)
	}

	// Concurrent read safety under -race
	m, _ := Parse([]byte(vectorMsgA), ParseOptions{})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				_, _ = m.Get("PID.5.2")
				_ = m.Info()
				_ = m.Serialize()
			}
		}()
	}
	wg.Wait()

	// Property: Set/Get inverse across special bytes with deterministic PRNG
	rng := rand.New(rand.NewSource(42))
	alphabet := []byte("ABCabc123|^~\\&\n\r\t\x00é ")
	for i := 0; i < 100; i++ {
		n := rng.Intn(40)
		b := make([]byte, n)
		for k := range b {
			b[k] = alphabet[rng.Intn(len(alphabet))]
		}
		v := string(b)
		if v == `""` {
			v = "not-null"
		}
		cp := m.Clone()
		if err := cp.Set("NTE.3", v); err != nil {
			if !errors.Is(err, ErrSegmentNotFound) {
				t.Fatal(err)
			}
			_ = cp.AddSegment("NTE|1", "")
			if err := cp.Set("NTE.3", v); err != nil {
				t.Fatal(err)
			}
		}
		reparsed, err := Parse(cp.Serialize(), ParseOptions{})
		if err != nil {
			t.Fatalf("round-trip Parse failed: %v", err)
		}
		got, ok := reparsed.Get("NTE.3")
		if !ok || got != v {
			t.Fatalf("round-trip Set/Get mismatch: got (%q,%v), want %q", got, ok, v)
		}
	}
}

func TestHL7StrictErrorsAndAdapters(t *testing.T) {
	if _, err := Parse(nil, ParseOptions{}); !errors.Is(err, ErrNoMSH) {
		t.Errorf("empty input should return ErrNoMSH, got %v", err)
	}
	if _, err := Parse([]byte("\xEF\xBB\xBF"+vectorMsgA), ParseOptions{Strict: true}); !errors.Is(err, ErrNoMSH) {
		t.Errorf("strict BOM should fail, got %v", err)
	}
	if _, err := Parse([]byte("MSH|^~\\&\rPID|1\n"), ParseOptions{Strict: true}); !errors.Is(err, ErrBadSegment) {
		t.Errorf("strict LF should fail, got %v", err)
	}
	if _, err := Parse([]byte("MSH|^^\\&\r"), ParseOptions{}); !errors.Is(err, ErrBadEncodingChars) {
		t.Errorf("duplicate delims should fail, got %v", err)
	}
	if _, err := Parse([]byte(strings.Repeat("A", 100)), ParseOptions{MaxSize: 16}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("oversized should fail, got %v", err)
	}

	m, err := New(DefaultDelimiters())
	if err != nil {
		t.Fatal(err)
	}
	if err := m.AddSegment("PID|1||99", ""); err != nil {
		t.Fatal(err)
	}
	if err := m.SetRaw("PID.5", "Doe^John&Jr"); err != nil {
		t.Fatal(err)
	}
	if v, ok := m.Get("PID.5.2.1"); !ok || v != "John" {
		t.Errorf("implicit subcomponent PID.5.2.1 = (%q, %v)", v, ok)
	}
	if !m.Exists("PID.5.2") || m.Exists("ZZZ.1") {
		t.Error("Exists mismatch")
	}
	if err := m.SetNull("PID.4"); err != nil || !m.IsNull("PID.4") {
		t.Errorf("SetNull/IsNull failed: %v", err)
	}
	if err := m.Delete("PID.5.2.1"); err != nil {
		t.Fatal(err)
	}
	if err := m.Delete("MSH"); !errors.Is(err, ErrReadOnlyPath) {
		t.Errorf("Delete MSH should fail, got %v", err)
	}

	var typ Type
	if typ.Name() != datatype.TypeHL7v2 {
		t.Errorf("Type.Name = %q", typ.Name())
	}
	doc, err := typ.Parse([]byte(vectorMsgA), datatype.ParseOptions{})
	if err != nil {
		t.Fatal(err)
	}
	_ = typ.New(datatype.ParseOptions{})
	if err := doc.Set("PID.6", "M"); err != nil {
		t.Fatal(err)
	}
	_ = doc.Delete("EVN")
	if b, err := doc.Serialize(); err != nil || len(b) == 0 {
		t.Errorf("doc.Serialize failed: %v", err)
	}
	if _, err := ParseTS("20240102030405.12", time.UTC); err != nil {
		t.Errorf("ParseTS fraction2 failed: %v", err)
	}

	// Additional path/error/control/formatting coverage
	if ts, err := ParseTS("20240102030405-0500", time.UTC); err != nil || ts.Format("2006-01-02") != "2024-01-02" {
		t.Errorf("ParseTS zone/format failed: %v", err)
	}
	_ = Escape("\x01\r\n", DefaultDelimiters())
	_, _ = Unescape(`\XZZZZ\\unknown`, DefaultDelimiters())
	if _, err := m.Get("BAD PATH"); err {
		t.Error("expected false for bad path")
	}
	if err := m.SetRaw("PID.5", "bad\rline"); !errors.Is(err, ErrInvalidValue) {
		t.Errorf("SetRaw newline should fail: %v", err)
	}
	if err := m.AddSegment("BAD\rSEG", ""); !errors.Is(err, ErrBadSegment) {
		t.Errorf("AddSegment newline should fail: %v", err)
	}
	if err := m.AddSegment("MSH|^~\\&", ""); !errors.Is(err, ErrBadSegment) {
		t.Errorf("AddSegment MSH should fail: %v", err)
	}
	if err := m.AddSegment("NTE|1", "OBX[99]"); !errors.Is(err, ErrSegmentNotFound) {
		t.Errorf("AddSegment missing target should fail: %v", err)
	}
	if v := m.SerializeWithOptions(SerializeOptions{Terminator: "\n", NoTrailingTerminator: true}); len(v) == 0 || v[len(v)-1] == '\n' {
		t.Errorf("NoTrailingTerminator failed: %q", v)
	}
	// Version < 2.5 ERR format + AckEnhanced
	v23, _ := Parse([]byte("MSH|^~\\&|A|B|C|D|2024||ADT^A01|M1|P|2.3\r"), ParseOptions{})
	ack23, err := BuildACK(v23, AckOptions{Mode: AckEnhanced, Code: AckCE, Error: &AckError{Code: "101", CodeText: "Err", Segment: "PID", SegmentSeq: 1, FieldPos: 3, Detail: "bad"}})
	if err != nil || ack23.Count("ERR") != 1 {
		t.Errorf("2.3 enhanced CE ACK failed: %v", err)
	}
	v25, _ := Parse([]byte("MSH|^~\\&|A|B|C|D|2024||ADT^A01|M1|P|2.5.1\r"), ParseOptions{})
	ack25, err := BuildACK(v25, AckOptions{Mode: AckEnhanced, Code: AckCR, Error: &AckError{Code: "207", CodeText: "AppErr", Segment: "PID", SegmentSeq: 1, FieldPos: 5, Detail: "bad name"}, Zone: time.FixedZone("CET", 3600)})
	if err != nil || ack25.Count("ERR") != 1 {
		t.Errorf("2.5 enhanced CR ACK failed: %v", err)
	}
	if err := m.Delete("PID.5.2.99"); err != nil {
		t.Errorf("Delete non-existent sub should be no-op: %v", err)
	}
	if err := m.Delete("ZZZ"); err != nil {
		t.Errorf("Delete non-existent seg should be no-op: %v", err)
	}
	for _, badP := range []string{"", "AB", "PID[0]", "PID.1.1.1.1", "PID.a", "PID.1[bad]", "PID.1[1][2]"} {
		if _, err := parsePath(badP); !errors.Is(err, ErrBadPath) {
			t.Errorf("expected ErrBadPath for %q, got %v", badP, err)
		}
	}

	// Each field/component paths, early termination, GetRaw, SegmentNames, batch edge cases
	var obxVals []string
	for n := range m.Each("PID.3[*]") {
		if v, ok := n.Get("."); ok {
			obxVals = append(obxVals, n.Path()+"="+v)
		}
	}
	if len(obxVals) == 0 {
		t.Error("expected Each(PID.3[*]) results")
	}
	for range m.Each("MSH.1") {
		break
	}
	if _, ok := m.GetRaw("PID.4"); !ok {
		t.Error("expected GetRaw(PID.4) ok")
	}
	if names := m.SegmentNames(); len(names) < 2 {
		t.Errorf("SegmentNames unexpected: %+v", names)
	}
	if _, err := Parse([]byte("MSH|^~\\&\rPID|1\rEVN|A01\r"), ParseOptions{MaxSegments: 2}); !errors.Is(err, ErrTooManySegments) {
		t.Errorf("expected ErrTooManySegments, got %v", err)
	}
	if _, err := Parse([]byte("MSH|^~\\&\rPID|1|"+strings.Repeat("x", 100)+"\r"), ParseOptions{MaxSegmentLength: 32}); !errors.Is(err, ErrSegmentTooLong) {
		t.Errorf("expected ErrSegmentTooLong, got %v", err)
	}
	if _, err := Parse([]byte("MSH|^~\\&"+strings.Repeat("|", 10)+"\r"), ParseOptions{MaxFields: 3}); !errors.Is(err, ErrTooManyFields) {
		t.Errorf("expected ErrTooManyFields, got %v", err)
	}
	if _, err := Parse([]byte("MSH|^~\\&\rBADSEG|1\r"), ParseOptions{Strict: true}); !errors.Is(err, ErrBadSegment) {
		t.Errorf("strict bad segment should fail, got %v", err)
	}
	if _, err := ParseTS("20240101.1", time.UTC); !errors.Is(err, ErrInvalidTS) {
		t.Errorf("dot without seconds should fail: %v", err)
	}
	if m2, err := New(Delimiters{Field: '|', Component: '^', Repetition: '~', Escape: '\\', Subcomponent: '&', Truncation: '#'}); err != nil || m2.Delimiters().EncodingChars() != `^~\&`+"#" {
		t.Errorf("Truncation delimiter New failed: %v", err)
	}
	_ = BuildFallbackNAK([]byte("not hl7"), nil, AckOptions{Code: AckAR, Text: "custom nak"})
	_ = (&ParseError{Err: ErrBadSegment, Line: 1, Offset: 2, Detail: "x"}).Unwrap()
	_ = (&ParseError{Err: ErrBadSegment, Line: 1, Offset: 2}).Error()
	if err := m.SetRaw("MSH.2", "abcd"); !errors.Is(err, ErrReadOnlyPath) {
		t.Errorf("SetRaw MSH.2 should fail: %v", err)
	}
	if _, err := Parse([]byte("MSH|^~\\&\rPID|1\rEXTRA"), ParseOptions{Strict: false}); err != nil {
		t.Errorf("trailing fold should not fail in lenient mode: %v", err)
	}
	if _, err := ParseTS("20240230", time.UTC); !errors.Is(err, ErrInvalidTS) {
		t.Errorf("Feb 30 should fail: %v", err)
	}
	if len(ExtractDefaultMetadata(nil)) != 0 {
		t.Error("ExtractDefaultMetadata(nil) should return empty map")
	}
	if v := m.GetAll("BAD PATH"); v != nil {
		t.Errorf("GetAll(bad path) should be nil, got %+v", v)
	}
	if err := m.AddSegment("OBX|1", "OBX[*]"); !errors.Is(err, ErrBadPath) {
		t.Errorf("AddSegment wildcard target should fail: %v", err)
	}
	if err := m.RemoveSegment("ab", 1); !errors.Is(err, ErrBadPath) {
		t.Errorf("RemoveSegment bad name should fail: %v", err)
	}
	// Set on wildcard rep & Delete wildcard rep & BuildACK with MSH.18 and no trigger
	if err := m.Set("PID.3[*]", "REPLACED"); err != nil {
		t.Fatal(err)
	}
	_ = m.Delete("PID.3[99]")
	_ = m.Delete("PID.5.99")
	withCharset, _ := Parse([]byte("MSH|^~\\&|A|B|C|D|2024||ADT|M1|P|2.5.1||||||UNICODE UTF-8\r"), ParseOptions{})
	if ackC, err := BuildACK(withCharset, AckOptions{Mode: AckOriginal, Code: AckAA, SendingApp: "OVAPP", SendingFacility: "OVFAC"}); err != nil {
		t.Errorf("BuildACK with charset & overrides failed: %v", err)
	} else if cs, _ := ackC.Get("MSH.18"); cs != "UNICODE UTF-8" {
		t.Errorf("expected MSH.18 copied, got %q", cs)
	}
	if err := m.Delete("MSH.1"); !errors.Is(err, ErrReadOnlyPath) {
		t.Errorf("Delete MSH.1 should fail: %v", err)
	}
	if _, err := ParseTS("20240102030405.12345", time.UTC); !errors.Is(err, ErrInvalidTS) {
		t.Errorf("5-digit fraction TS should fail, got %v", err)
	}
	// Each over explicit field/subcomponent & Get on root
	for n := range m.Each("PID.5.1") {
		if v, ok := n.Get("."); !ok || v == "" {
			t.Errorf("Each(PID.5.1) node unexpected: (%q, %v)", v, ok)
		}
	}
	if _, err := ParseBatch(nil, ParseOptions{}); !errors.Is(err, ErrNoMSH) {
		t.Errorf("empty ParseBatch should error, got %v", err)
	}
	if _, err := BuildACK(nil, AckOptions{}); !errors.Is(err, ErrNoMSH) {
		t.Errorf("BuildACK(nil) should return ErrNoMSH, got %v", err)
	}
	_ = DefaultAckControlID()
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(vectorMsgA))
	f.Add([]byte("MSH|^~\\&\rPID|1||\"\"\r"))
	f.Fuzz(func(t *testing.T, data []byte) {
		m, err := Parse(data, ParseOptions{MaxSize: 64 << 10})
		if err != nil {
			return
		}
		out := m.Serialize()
		if _, err := Parse(out, ParseOptions{MaxSize: 128 << 10}); err != nil {
			t.Fatalf("Serialize produced unparseable HL7: %v\ninput=%q\noutput=%q", err, data, out)
		}
	})
}

func BenchmarkParseAndInfoADT(b *testing.B) {
	raw := []byte(vectorMsgA + fmt.Sprintf("NTE|1||%s\r", strings.Repeat("X", 1024)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		m, err := Parse(raw, ParseOptions{})
		if err != nil {
			b.Fatal(err)
		}
		_ = m.Info()
	}
}
