// SPDX-License-Identifier: MPL-2.0

package message

import (
	"encoding/json"
	"math"
	"testing"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

func TestTransitionGuardExhaustive(t *testing.T) {
	allowed := map[NodeKind]map[Status]map[Status]bool{
		NodeKindInput: {
			StatusReceived: {StatusTransformed: true, StatusFiltered: true, StatusError: true},
		},
		NodeKindInternal: {
			StatusPending: {StatusTransformed: true, StatusFiltered: true, StatusError: true},
		},
		NodeKindOutput: {
			StatusPending:     {StatusFiltered: true, StatusError: true, StatusTransformed: true, StatusSent: true},
			StatusTransformed: {StatusQueued: true, StatusSent: true, StatusError: true},
			StatusQueued:      {StatusSent: true, StatusError: true, StatusQueued: true},
			StatusError:       {StatusQueued: true},
		},
	}

	kinds := []NodeKind{NodeKindInput, NodeKindInternal, NodeKindOutput}
	statuses := AllStatuses()

	for _, k := range kinds {
		for _, from := range statuses {
			for _, to := range statuses {
				wantOK := allowed[k][from][to]
				err := ValidateTransition(k, from, to)
				if wantOK && err != nil {
					t.Errorf("ValidateTransition(%s, %s, %s) failed: %v", k, from, to, err)
				}
				if !wantOK {
					if err == nil {
						t.Errorf("ValidateTransition(%s, %s, %s) succeeded, expected error", k, from, to)
					} else if !errs.HasKind(err, errs.KindConflict) {
						t.Errorf("ValidateTransition(%s, %s, %s) kind = %v, want conflict", k, from, to, errs.KindOf(err))
					}
				}
			}
		}
	}

	// Invalid kind and invalid status ordinals.
	if err := ValidateTransition(NodeKind("bogus"), StatusPending, StatusSent); err == nil {
		t.Fatal("expected error for invalid node kind")
	}
	if err := ValidateTransition(NodeKindInput, Status(99), StatusTransformed); err == nil {
		t.Fatal("expected error for invalid from status")
	}
	if err := ValidateTransition(NodeKindInput, StatusReceived, Status(99)); err == nil {
		t.Fatal("expected error for invalid to status")
	}
}

func TestNoUnreachableStatesPerNodeKind(t *testing.T) {
	expectedReachable := map[NodeKind][]Status{
		NodeKindInput:    {StatusReceived, StatusTransformed, StatusFiltered, StatusError},
		NodeKindInternal: {StatusPending, StatusTransformed, StatusFiltered, StatusError},
		NodeKindOutput:   {StatusPending, StatusFiltered, StatusError, StatusTransformed, StatusSent, StatusQueued},
	}

	for kind, wantStates := range expectedReachable {
		initState, err := InitialStatus(kind)
		if err != nil {
			t.Fatalf("InitialStatus(%s): %v", kind, err)
		}

		visited := map[Status]bool{initState: true}
		queue := []Status{initState}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			for _, next := range AllowedTransitions(kind, cur) {
				if !visited[next] {
					visited[next] = true
					queue = append(queue, next)
				}
			}
		}

		if len(visited) != len(wantStates) {
			t.Fatalf("kind %s reachable count = %d, want %d (%v)", kind, len(visited), len(wantStates), visited)
		}
		for _, ws := range wantStates {
			if !visited[ws] {
				t.Errorf("kind %s state %s is unreachable from %s", kind, ws, initState)
			}
		}
	}

	if _, err := InitialStatus(NodeKind("bad")); err == nil {
		t.Fatal("expected error for unknown kind")
	}
	if !IsTerminal(NodeKindInput, StatusTransformed) || IsTerminal(NodeKindOutput, StatusError) {
		t.Fatal("unexpected IsTerminal results")
	}
}

func TestStatusOrdinalsMasksAndStages(t *testing.T) {
	wantOrdinals := map[Status]uint8{
		StatusReceived:    0,
		StatusFiltered:    1,
		StatusTransformed: 2,
		StatusSent:        3,
		StatusQueued:      4,
		StatusError:       5,
		StatusPending:     6,
	}
	for s, ord := range wantOrdinals {
		if uint8(s) != ord {
			t.Fatalf("status %s ordinal = %d, want %d", s, s, ord)
		}
		if s.Mask() != uint32(1)<<ord {
			t.Fatalf("status %s mask = %d, want %d", s, s.Mask(), uint32(1)<<ord)
		}
	}

	var mask StatusMask
	mask = mask.With(StatusSent).With(StatusError)
	if !mask.Has(StatusSent) || !mask.Has(StatusError) || mask.Has(StatusFiltered) {
		t.Fatalf("unexpected mask bits: %b", mask)
	}

	for _, st := range AllContentStages() {
		raw, err := json.Marshal(st)
		if err != nil {
			t.Fatalf("marshal stage %s: %v", st, err)
		}
		var out ContentStage
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("unmarshal stage %s: %v", raw, err)
		}
		if out != st || out.ColumnName() == "" {
			t.Fatalf("stage roundtrip failed: got %v, want %v", out, st)
		}
	}
}

func TestMessageIDJSONAndDeriveStatus(t *testing.T) {
	safe := MessageID(1 << 53)
	rawSafe, err := json.Marshal(safe)
	if err != nil {
		t.Fatalf("marshal safe: %v", err)
	}
	if string(rawSafe) != "9007199254740992" {
		t.Fatalf("safe MessageID = %s, want number", rawSafe)
	}

	big := MessageID((1 << 53) + 1)
	rawBig, err := json.Marshal(big)
	if err != nil {
		t.Fatalf("marshal big: %v", err)
	}
	if string(rawBig) != `"9007199254740993"` {
		t.Fatalf("big MessageID = %s, want quoted string", rawBig)
	}

	var decSafe, decBig, decMax MessageID
	if err := json.Unmarshal(rawSafe, &decSafe); err != nil || decSafe != safe {
		t.Fatalf("unmarshal safe: %v (%d)", err, decSafe)
	}
	if err := json.Unmarshal(rawBig, &decBig); err != nil || decBig != big {
		t.Fatalf("unmarshal big: %v (%d)", err, decBig)
	}
	maxRaw, _ := json.Marshal(MessageID(math.MaxInt64))
	if err := json.Unmarshal(maxRaw, &decMax); err != nil || decMax != MessageID(math.MaxInt64) {
		t.Fatalf("unmarshal max: %v (%d)", err, decMax)
	}

	if got := DeriveMessageStatus([]Status{StatusSent, StatusError}); got != StatusError {
		t.Fatalf("DeriveMessageStatus = %s, want ERROR", got)
	}
	if got := DeriveMessageStatus([]Status{StatusSent, StatusQueued}); got != StatusQueued {
		t.Fatalf("DeriveMessageStatus = %s, want QUEUED", got)
	}
	if got := DeriveMessageStatus([]Status{StatusTransformed, StatusSent}); got != StatusSent {
		t.Fatalf("DeriveMessageStatus = %s, want SENT", got)
	}
	if got := DeriveMessageStatus([]Status{StatusFiltered}); got != StatusFiltered {
		t.Fatalf("DeriveMessageStatus = %s, want FILTERED", got)
	}
}

func TestMessageJSONRoundTrip(t *testing.T) {
	msg := Message{
		FlowID:       "11111111-1111-1111-1111-111111111111",
		MessageID:    MessageID(42),
		ReceivedAtNs: 1700000000,
		ServerID:     "node-1",
		Status:       StatusSent,
		MessageType:  "ADT^A01",
		Nodes: []NodeMessage{
			{
				FlowID:    "11111111-1111-1111-1111-111111111111",
				MessageID: 42,
				NodeSeq:   0,
				NodeID:    "mllp-in",
				NodeKind:  NodeKindInput,
				NodeName:  "ADT MLLP In",
				Status:    StatusTransformed,
				Contents: map[ContentStage][]byte{
					StageRaw: []byte("MSH|^~\\&|"),
				},
			},
		},
	}

	raw, err := json.Marshal(msg)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var out Message
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if out.MessageID != msg.MessageID || out.Status != StatusSent || len(out.Nodes) != 1 {
		t.Fatalf("unexpected roundtrip: %+v", out)
	}
}
