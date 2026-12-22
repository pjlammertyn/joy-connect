// SPDX-License-Identifier: MPL-2.0

package message

import (
	"fmt"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

// NodeKind identifies a connector's role within a Flow DAG (SPEC §3.1).
type NodeKind string

const (
	NodeKindInput    NodeKind = "input"
	NodeKindInternal NodeKind = "internal"
	NodeKindOutput   NodeKind = "output"
)

// Valid reports whether k is one of input, internal, or output.
func (k NodeKind) Valid() bool {
	return k == NodeKindInput || k == NodeKindInternal || k == NodeKindOutput
}

// QueueState tracks durable output queue dispatch state.
type QueueState string

const (
	QueueStateNone    QueueState = ""
	QueueStateReady   QueueState = "READY"
	QueueStateSending QueueState = "SENDING"
)

// transitionTable encodes the authoritative node-message state machine (engine.md §6.1).
var transitionTable = map[NodeKind]map[Status][]Status{
	NodeKindInput: {
		StatusReceived: {StatusTransformed, StatusFiltered, StatusError},
	},
	NodeKindInternal: {
		StatusPending: {StatusTransformed, StatusFiltered, StatusError},
	},
	NodeKindOutput: {
		StatusPending:     {StatusFiltered, StatusError, StatusTransformed, StatusSent},
		StatusTransformed: {StatusQueued, StatusSent, StatusError},
		StatusQueued:      {StatusSent, StatusError, StatusQueued},
		StatusError:       {StatusQueued},
	},
}

// InitialStatus returns the initial status for a newly created node message of kind.
func InitialStatus(kind NodeKind) (Status, error) {
	switch kind {
	case NodeKindInput:
		return StatusReceived, nil
	case NodeKindInternal, NodeKindOutput:
		return StatusPending, nil
	default:
		return 0, errs.New(errs.KindValidation, "invalid_node_kind", fmt.Sprintf("unknown node kind %q", kind))
	}
}

// ValidateTransition enforces the engine.md §6.1 state machine for (kind, from -> to).
func ValidateTransition(kind NodeKind, from, to Status) error {
	if !kind.Valid() {
		return errs.New(errs.KindValidation, "invalid_node_kind", fmt.Sprintf("unknown node kind %q", kind))
	}
	if !from.Valid() {
		return errs.New(errs.KindValidation, "invalid_status", fmt.Sprintf("unknown source status %d", from))
	}
	if !to.Valid() {
		return errs.New(errs.KindValidation, "invalid_status", fmt.Sprintf("unknown target status %d", to))
	}

	allowed := transitionTable[kind][from]
	for _, candidate := range allowed {
		if candidate == to {
			return nil
		}
	}
	return errs.New(errs.KindConflict, "illegal_state_transition",
		fmt.Sprintf("illegal %s transition from %s to %s", kind, from, to))
}

// AllowedTransitions returns a copy of valid next statuses from (kind, from).
func AllowedTransitions(kind NodeKind, from Status) []Status {
	allowed := transitionTable[kind][from]
	if len(allowed) == 0 {
		return nil
	}
	cp := make([]Status, len(allowed))
	copy(cp, allowed)
	return cp
}

// IsTerminal reports whether status s has no outgoing transitions for node kind.
func IsTerminal(kind NodeKind, s Status) bool {
	if !kind.Valid() || !s.Valid() {
		return false
	}
	return len(transitionTable[kind][s]) == 0
}

// DeriveMessageStatus computes a message's overall status from its node-message statuses (SPEC §3.3).
// Precedence: ERROR > QUEUED/PENDING > SENT > FILTERED > TRANSFORMED > RECEIVED.
func DeriveMessageStatus(nodeStatuses []Status) Status {
	if len(nodeStatuses) == 0 {
		return StatusReceived
	}
	var hasQueued, hasPending, hasSent, hasFiltered, hasTransformed bool
	for _, s := range nodeStatuses {
		switch s {
		case StatusError:
			return StatusError
		case StatusQueued:
			hasQueued = true
		case StatusPending:
			hasPending = true
		case StatusSent:
			hasSent = true
		case StatusFiltered:
			hasFiltered = true
		case StatusTransformed:
			hasTransformed = true
		}
	}
	switch {
	case hasQueued:
		return StatusQueued
	case hasPending:
		return StatusPending
	case hasSent:
		return StatusSent
	case hasFiltered:
		return StatusFiltered
	case hasTransformed:
		return StatusTransformed
	default:
		return StatusReceived
	}
}
