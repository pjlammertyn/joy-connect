// SPDX-License-Identifier: MPL-2.0

package search

import (
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/msglog"
)

func TestSortKeysAndCompare(t *testing.T) {
	defs := map[string]msglog.FieldDef{
		"age":   {Name: "age", Type: msglog.FieldInt},
		"score": {Name: "score", Type: msglog.FieldDouble},
		"flag":  {Name: "flag", Type: msglog.FieldBool},
		"ts":    {Name: "ts", Type: msglog.FieldTimestamp},
		"label": {Name: "label", Type: msglog.FieldString},
	}

	// valueToSortKey across missing/null, field def types, and dynamic value types.
	if isNum, _, _ := valueToSortKey(msglog.Value{}, defs["age"], false); isNum {
		t.Fatal("missing value should not be numeric")
	}
	if isNum, _, _ := valueToSortKey(msglog.Value{Null: true}, defs["age"], true); isNum {
		t.Fatal("null value should not be numeric")
	}
	if isNum, num, _ := valueToSortKey(msglog.Value{Type: msglog.FieldInt, I: 42}, defs["age"], true); !isNum || num != 42 {
		t.Fatalf("FieldInt def: got (%v, %v)", isNum, num)
	}
	if isNum, num, _ := valueToSortKey(msglog.Value{Type: msglog.FieldTimestamp, I: 99}, defs["ts"], true); !isNum || num != 99 {
		t.Fatalf("FieldTimestamp def: got (%v, %v)", isNum, num)
	}
	if isNum, num, _ := valueToSortKey(msglog.Value{Type: msglog.FieldDouble, F: 3.5}, defs["score"], true); !isNum || num != 3.5 {
		t.Fatalf("FieldDouble def: got (%v, %v)", isNum, num)
	}
	if isNum, num, _ := valueToSortKey(msglog.Value{Type: msglog.FieldInt, I: 7}, msglog.FieldDef{}, true); !isNum || num != 7 {
		t.Fatalf("dynamic FieldInt: got (%v, %v)", isNum, num)
	}
	if isNum, num, _ := valueToSortKey(msglog.Value{Type: msglog.FieldDouble, F: 1.25}, msglog.FieldDef{}, true); !isNum || num != 1.25 {
		t.Fatalf("dynamic FieldDouble: got (%v, %v)", isNum, num)
	}
	if isNum, _, s := valueToSortKey(msglog.Value{Type: msglog.FieldString, S: "hi"}, defs["label"], true); isNum || s != "hi" {
		t.Fatalf("FieldString: got (%v, %q)", isNum, s)
	}

	// hitSortKey across built-in and meta columns.
	h := Hit{
		TsNs:        100,
		MessageID:   5,
		NodeSeq:     2,
		NodeID:      "n1",
		NodeName:    "Listener",
		MessageType: "ADT^A01",
		Status:      "SENT",
		Meta:        map[string]msglog.Value{"age": {Type: msglog.FieldInt, I: 30}},
	}
	if got := hitSortKey("connector", h, defs).str; got != "Listener" {
		t.Fatalf("connector with name = %q", got)
	}
	h.NodeName = ""
	if got := hitSortKey("connector", h, defs).str; got != "n1" {
		t.Fatalf("connector fallback id = %q", got)
	}
	if got := hitSortKey("message_type", h, defs).str; got != "ADT^A01" {
		t.Fatalf("message_type = %q", got)
	}
	if got := hitSortKey("status", h, defs).str; got != "SENT" {
		t.Fatalf("status = %q", got)
	}
	if sk := hitSortKey("meta:age", h, defs); !sk.isNum || sk.num != 30 {
		t.Fatalf("meta:age = %+v", sk)
	}

	// compareSortKey across ts_ns, message_id, mixed num/non-num, case-insensitive string tie-break.
	if compareSortKey("", sortKeyVal{tsNs: 1, msgID: 2}, sortKeyVal{tsNs: 2, msgID: 1}) >= 0 {
		t.Fatal("ts_ns asc")
	}
	if compareSortKey("message_id", sortKeyVal{msgID: 1, nodeSeq: 2}, sortKeyVal{msgID: 1, nodeSeq: 1}) <= 0 {
		t.Fatal("message_id tie break nodeSeq")
	}
	if compareSortKey("status", sortKeyVal{isNum: false, str: "x"}, sortKeyVal{isNum: true, num: 1}) >= 0 {
		t.Fatal("non-num should sort before num")
	}
	if compareSortKey("status", sortKeyVal{isNum: true, num: 1}, sortKeyVal{isNum: false, str: "x"}) <= 0 {
		t.Fatal("num should sort after non-num")
	}
	if compareSortKey("status", sortKeyVal{isNum: true, num: 2}, sortKeyVal{isNum: true, num: 10}) >= 0 {
		t.Fatal("num compare")
	}
	if compareSortKey("status", sortKeyVal{str: "alpha"}, sortKeyVal{str: "beta"}) >= 0 {
		t.Fatal("string compare")
	}
	if compareSortKey("status", sortKeyVal{str: "Alpha"}, sortKeyVal{str: "alpha"}) >= 0 {
		t.Fatal("case-sensitive tie break")
	}
	if compareSortKey("status", sortKeyVal{str: "a", msgID: 1}, sortKeyVal{str: "a", msgID: 2}) >= 0 {
		t.Fatal("final msgID tie break")
	}
}

func TestHasReachedWatermarkBranches(t *testing.T) {
	fi := msglog.FileInfo{MinTs: 10, MaxTs: 20, MinMessageID: 10, MaxMessageID: 20}
	hits := []Hit{
		{TsNs: 30, MessageID: 30, NodeSeq: 1},
		{TsNs: 31, MessageID: 30, NodeSeq: 2}, // dup message_id
		{TsNs: 32, MessageID: 32, NodeSeq: 1},
		{TsNs: 5, MessageID: 5, NodeSeq: 1},
		{TsNs: 4, MessageID: 4, NodeSeq: 1},
	}

	if hasReachedWatermark(hits, fi, Query{SortBy: "status", Limit: 1}, cursorPos{}, false) {
		t.Fatal("non-watermark sort should return false")
	}
	if hasReachedWatermark(hits, fi, Query{SortBy: "ts_ns", Limit: -1}, cursorPos{}, false) {
		t.Fatal("non-positive target should return false")
	}
	// message_id grouped desc with cursor (only 30 < 31, ahead=1 < target=2)
	if hasReachedWatermark(hits, fi, Query{SortBy: "message_id", Direction: DirDesc, GroupByMessage: true, Limit: 1}, cursorPos{MessageID: 31}, true) {
		t.Fatal("only 1 message ahead of 31 and > 20, target is 2")
	}
	// message_id grouped desc without cursor (30 and 32 are both > 20 -> 2 >= 1+1)
	if !hasReachedWatermark(hits, fi, Query{SortBy: "message_id", Direction: DirDesc, GroupByMessage: true, Limit: 1}, cursorPos{}, false) {
		t.Fatal("expected watermark message_id grouped desc")
	}
	if hasReachedWatermark(hits, fi, Query{SortBy: "message_id", Direction: DirDesc, GroupByMessage: true, Limit: 5}, cursorPos{}, false) {
		t.Fatal("should not reach watermark with limit 5")
	}
	// message_id ungrouped asc with cursor
	if !hasReachedWatermark(hits, fi, Query{SortBy: "message_id", Direction: DirAsc, Limit: 1}, cursorPos{MessageID: 3, NodeSeq: 0}, true) {
		t.Fatal("expected watermark message_id asc with cursor")
	}
	if hasReachedWatermark(hits, fi, Query{SortBy: "message_id", Direction: DirAsc, Limit: 1}, cursorPos{MessageID: 5, NodeSeq: 1}, true) {
		t.Fatal("cursor skips 5 and 4")
	}
	// ts_ns grouped desc with cursor
	if !hasReachedWatermark(hits, fi, Query{SortBy: "ts_ns", Direction: DirDesc, GroupByMessage: true, Limit: 1}, cursorPos{TsNs: 40, MessageID: 99}, true) {
		t.Fatal("expected watermark ts_ns grouped desc")
	}
	if hasReachedWatermark(hits, fi, Query{SortBy: "ts_ns", Direction: DirDesc, GroupByMessage: true, Limit: 1}, cursorPos{TsNs: 29, MessageID: 1}, true) {
		t.Fatal("cursor skips all rows >= 29")
	}
	// ts_ns ungrouped asc with cursor
	if !hasReachedWatermark(hits, fi, Query{SortBy: "ts_ns", Direction: DirAsc, Limit: 1}, cursorPos{TsNs: 1, MessageID: 1}, true) {
		t.Fatal("expected watermark ts_ns asc")
	}
	if hasReachedWatermark(hits, fi, Query{SortBy: "ts_ns", Direction: DirAsc, Limit: 1}, cursorPos{TsNs: 6, MessageID: 1}, true) {
		t.Fatal("cursor skips rows <= 6")
	}
}

func TestBuildSingleMetaSQLAllBranches(t *testing.T) {
	defs := map[string]msglog.FieldDef{
		"num": {Name: "num", Type: msglog.FieldInt},
		"str": {Name: "str", Type: msglog.FieldString},
	}
	sVal := func(s string) msglog.Value { return msglog.Value{Type: msglog.FieldString, S: s} }
	nullVal := msglog.Value{Type: msglog.FieldString, Null: true}

	cases := []struct {
		name   string
		pred   Pred
		wantOK bool
	}{
		{"mt_isnull", Pred{Field: "message_type", Op: OpIsNull}, true},
		{"mt_notnull", Pred{Field: "message_type", Op: OpNotNull}, true},
		{"mt_eq_empty", Pred{Field: "message_type", Op: OpEq}, false},
		{"mt_eq_blank", Pred{Field: "message_type", Op: OpEq, Values: []msglog.Value{sVal("")}}, false},
		{"mt_eq_ci", Pred{Field: "message_type", Op: OpEq, IgnoreCase: true, Values: []msglog.Value{sVal("ADT")}}, true},
		{"mt_eq_ci_nonascii", Pred{Field: "message_type", Op: OpEq, IgnoreCase: true, Values: []msglog.Value{sVal("é")}}, false},
		{"mt_eq_cs", Pred{Field: "message_type", Op: OpEq, Values: []msglog.Value{sVal("ADT")}}, true},
		{"mt_in_empty", Pred{Field: "message_type", Op: OpIn}, false},
		{"mt_in_only_null", Pred{Field: "message_type", Op: OpIn, Values: []msglog.Value{nullVal, sVal("")}}, false},
		{"mt_in_ci_nonascii", Pred{Field: "message_type", Op: OpIn, IgnoreCase: true, Values: []msglog.Value{sVal("é")}}, false},
		{"mt_in_ci", Pred{Field: "message_type", Op: OpIn, IgnoreCase: true, Values: []msglog.Value{sVal("ADT"), sVal("ORU")}}, true},
		{"mt_in_cs", Pred{Field: "message_type", Op: OpIn, Values: []msglog.Value{sVal("ADT")}}, true},
		{"mt_prefix_empty", Pred{Field: "message_type", Op: OpPrefix}, false},
		{"mt_prefix_ci_nonascii", Pred{Field: "message_type", Op: OpPrefix, IgnoreCase: true, Values: []msglog.Value{sVal("é")}}, false},
		{"mt_prefix_ci", Pred{Field: "message_type", Op: OpPrefix, IgnoreCase: true, Values: []msglog.Value{sVal("AD")}}, true},
		{"mt_prefix_cs", Pred{Field: "message_type", Op: OpPrefix, Values: []msglog.Value{sVal("AD")}}, true},
		{"mt_contains_empty", Pred{Field: "message_type", Op: OpContains}, false},
		{"mt_contains_ci_nonascii", Pred{Field: "message_type", Op: OpContains, IgnoreCase: true, Values: []msglog.Value{sVal("é")}}, false},
		{"mt_contains_ci", Pred{Field: "message_type", Op: OpContains, IgnoreCase: true, Values: []msglog.Value{sVal("DT")}}, true},
		{"mt_contains_cs", Pred{Field: "message_type", Op: OpContains, Values: []msglog.Value{sVal("DT")}}, true},
		{"mt_default", Pred{Field: "message_type", Op: OpGt}, false},

		{"typed_int_skip", Pred{Field: "num", Op: OpEq, Values: []msglog.Value{{Type: msglog.FieldInt, I: 1}}}, false},
		{"str_isnull", Pred{Field: "str", Op: OpIsNull}, true},
		{"str_notnull", Pred{Field: "str", Op: OpNotNull}, true},
		{"str_eq_empty", Pred{Field: "str", Op: OpEq}, false},
		{"str_eq_ci_nonascii", Pred{Field: "str", Op: OpEq, IgnoreCase: true, Values: []msglog.Value{sVal("é")}}, false},
		{"str_eq_ci", Pred{Field: "str", Op: OpEq, IgnoreCase: true, Values: []msglog.Value{sVal("abc")}}, true},
		{"str_eq_cs", Pred{Field: "str", Op: OpEq, Values: []msglog.Value{sVal("abc")}}, true},
		{"str_in_empty", Pred{Field: "str", Op: OpIn}, false},
		{"str_in_null", Pred{Field: "str", Op: OpIn, Values: []msglog.Value{nullVal}}, false},
		{"str_in_ci_nonascii", Pred{Field: "str", Op: OpIn, IgnoreCase: true, Values: []msglog.Value{sVal("é")}}, false},
		{"str_in_ci", Pred{Field: "str", Op: OpIn, IgnoreCase: true, Values: []msglog.Value{sVal("a"), sVal("b")}}, true},
		{"str_in_cs", Pred{Field: "str", Op: OpIn, Values: []msglog.Value{sVal("a")}}, true},
		{"str_prefix_empty", Pred{Field: "str", Op: OpPrefix}, false},
		{"str_prefix_ci_nonascii", Pred{Field: "str", Op: OpPrefix, IgnoreCase: true, Values: []msglog.Value{sVal("é")}}, false},
		{"str_prefix_ci", Pred{Field: "str", Op: OpPrefix, IgnoreCase: true, Values: []msglog.Value{sVal("ab")}}, true},
		{"str_prefix_cs", Pred{Field: "str", Op: OpPrefix, Values: []msglog.Value{sVal("ab")}}, true},
		{"str_contains_empty", Pred{Field: "str", Op: OpContains}, false},
		{"str_contains_ci_nonascii", Pred{Field: "str", Op: OpContains, IgnoreCase: true, Values: []msglog.Value{sVal("é")}}, false},
		{"str_contains_ci", Pred{Field: "str", Op: OpContains, IgnoreCase: true, Values: []msglog.Value{sVal("bc")}}, true},
		{"str_contains_cs", Pred{Field: "str", Op: OpContains, Values: []msglog.Value{sVal("bc")}}, true},
		{"str_default", Pred{Field: "str", Op: OpLt}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sql, _, ok := buildSingleMetaSQL(tc.pred, defs)
			if ok != tc.wantOK {
				t.Fatalf("ok=%v (sql=%q), want %v", ok, sql, tc.wantOK)
			}
		})
	}
}

func TestHelpersFormatInferStatusAndCoerce(t *testing.T) {
	m := formatMetaMap(map[string]msglog.Value{
		"null": {Null: true},
		"i":    {Type: msglog.FieldInt, I: 12},
		"ts":   {Type: msglog.FieldTimestamp, I: 34},
		"f":    {Type: msglog.FieldDouble, F: 2.5},
		"bt":   {Type: msglog.FieldBool, I: 1},
		"bf":   {Type: msglog.FieldBool, I: 0},
		"s":    {Type: msglog.FieldString, S: "ok"},
	})
	if len(m) != 6 || m["i"] != "12" || m["ts"] != "34" || m["f"] != "2.5" || m["bt"] != "true" || m["bf"] != "false" || m["s"] != "ok" {
		t.Fatalf("unexpected formatMetaMap: %#v", m)
	}

	for raw, want := range map[string]string{
		"  MSH|^~\\&|":   "hl7v2",
		`  {"a":1}`:      "json",
		`  [1,2]`:        "json",
		"  <Patient/>":   "xml",
		"  plain text  ": "raw",
	} {
		if got := inferPayloadDataType(raw); got != want {
			t.Fatalf("inferPayloadDataType(%q) = %q, want %q", raw, got, want)
		}
	}

	if got := higherMessageStatus("RECEIVED", "ERROR"); got != "ERROR" {
		t.Fatalf("higherMessageStatus = %q", got)
	}
	if got := higherMessageStatus("ERROR", "SENT"); got != "ERROR" {
		t.Fatalf("higherMessageStatus = %q", got)
	}
	if got := higherMessageStatus("FILTERED", "QUEUED"); got != "QUEUED" {
		t.Fatalf("higherMessageStatus = %q", got)
	}

	defs := map[string]msglog.FieldDef{
		"n": {Name: "n", Type: msglog.FieldInt},
		"d": {Name: "d", Type: msglog.FieldDouble},
		"s": {Name: "s", Type: msglog.FieldString},
	}
	if _, err := normalizeAndCoercePreds([]Pred{{Field: "  ", Op: OpEq}}, defs); err == nil {
		t.Fatal("expected empty field error")
	}
	if _, err := normalizeAndCoercePreds([]Pred{{Field: "s", Op: Op("nope")}}, defs); err == nil {
		t.Fatal("expected bad op error")
	}
	if _, err := normalizeAndCoercePreds([]Pred{{Field: "n", Op: OpEq, Values: []msglog.Value{{Type: msglog.FieldString, S: "abc"}}}}, defs); err == nil {
		t.Fatal("expected invalid int coerce error")
	}
	if _, err := normalizeAndCoercePreds([]Pred{{Field: "n", Op: OpEq, Values: []msglog.Value{{Type: msglog.FieldDouble, F: 3.14}}}}, defs); err == nil {
		t.Fatal("expected invalid double->int coerce error")
	}
	out, err := normalizeAndCoercePreds([]Pred{
		{Field: "s", Op: OpIsNull},
		{Field: "n", Op: OpEq, Values: []msglog.Value{{Null: true}, {Type: msglog.FieldString, S: "42"}}},
		{Field: "d", Op: OpEq, Values: []msglog.Value{{Type: msglog.FieldInt, I: 5}}},
		{Field: "s", Op: OpEq, Values: []msglog.Value{{Type: msglog.FieldInt, I: 9}}},
	}, defs)
	if err != nil || len(out) != 4 {
		t.Fatalf("normalizeAndCoercePreds valid: out=%#v err=%v", out, err)
	}
	if out[2].Values[0].Type != msglog.FieldDouble || out[2].Values[0].F != 5 {
		t.Fatalf("expected int promoted to double: %#v", out[2].Values[0])
	}
	if out[3].Values[0].Type != msglog.FieldString || out[3].Values[0].S != "9" {
		t.Fatalf("expected int formatted to string: %#v", out[3].Values[0])
	}

	// Extra pruneIntStats / pruneFloatStats / pruneStringStats branches.
	for _, op := range []Op{OpEq, OpGt, OpGe, OpLt, OpLe, OpIn, OpBetween, OpPrefix, OpContains} {
		_ = pruneIntStats(10, 20, Pred{Op: op, Values: []msglog.Value{{Type: msglog.FieldInt, I: 5}, {Type: msglog.FieldInt, I: 25}}})
		_ = pruneIntStats(10, 20, Pred{Op: op, Values: []msglog.Value{{Type: msglog.FieldInt, I: 25}, {Type: msglog.FieldInt, I: 30}}})
		_ = pruneFloatStats(10, 20, Pred{Op: op, Values: []msglog.Value{{Type: msglog.FieldDouble, F: 5}, {Type: msglog.FieldDouble, F: 25}}})
		_ = pruneFloatStats(10, 20, Pred{Op: op, Values: []msglog.Value{{Type: msglog.FieldDouble, F: 25}, {Type: msglog.FieldDouble, F: 30}}})
		_ = pruneStringStats("m", "t", Pred{Op: op, Values: []msglog.Value{{Type: msglog.FieldString, S: "a"}, {Type: msglog.FieldString, S: "z"}}})
		_ = pruneStringStats("m", "t", Pred{Op: op, Values: []msglog.Value{{Type: msglog.FieldString, S: "u"}, {Type: msglog.FieldString, S: "z"}}})
	}
}
