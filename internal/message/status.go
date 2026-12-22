// SPDX-License-Identifier: MPL-2.0

package message

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/pjlammertyn/joy-connect/internal/errs"
)

// Status identifies the lifecycle state of a message or connector node message.
// Ordinals are fixed by msglog.md §7.1 for Parquet status_mask bitmaps.
type Status uint8

const (
	StatusReceived    Status = 0
	StatusFiltered    Status = 1
	StatusTransformed Status = 2
	StatusSent        Status = 3
	StatusQueued      Status = 4
	StatusError       Status = 5
	StatusPending     Status = 6
)

var statusNames = [...]string{
	StatusReceived:    "RECEIVED",
	StatusFiltered:    "FILTERED",
	StatusTransformed: "TRANSFORMED",
	StatusSent:        "SENT",
	StatusQueued:      "QUEUED",
	StatusError:       "ERROR",
	StatusPending:     "PENDING",
}

// AllStatuses returns all valid statuses ordered by ordinal.
func AllStatuses() []Status {
	return []Status{
		StatusReceived,
		StatusFiltered,
		StatusTransformed,
		StatusSent,
		StatusQueued,
		StatusError,
		StatusPending,
	}
}

// Valid reports whether s is a defined status ordinal.
func (s Status) Valid() bool {
	return int(s) < len(statusNames)
}

// String returns the canonical uppercase status name.
func (s Status) String() string {
	if s.Valid() {
		return statusNames[s]
	}
	return fmt.Sprintf("UNKNOWN(%d)", s)
}

// Mask returns the single-bit mask (1 << ordinal) for catalog status_mask filtering.
func (s Status) Mask() uint32 {
	if !s.Valid() {
		return 0
	}
	return uint32(1) << uint(s)
}

// ParseStatus parses a status string (case-insensitive).
func ParseStatus(raw string) (Status, error) {
	upper := strings.ToUpper(strings.TrimSpace(raw))
	for i, name := range statusNames {
		if name == upper {
			return Status(i), nil
		}
	}
	return 0, errs.New(errs.KindValidation, "invalid_status", fmt.Sprintf("unknown message status %q", raw))
}

func (s Status) MarshalJSON() ([]byte, error) {
	if !s.Valid() {
		return nil, fmt.Errorf("invalid status ordinal %d", s)
	}
	return json.Marshal(s.String())
}

func (s *Status) UnmarshalJSON(data []byte) error {
	var raw string
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	parsed, err := ParseStatus(raw)
	if err != nil {
		return err
	}
	*s = parsed
	return nil
}

// StatusMask is a bitmask of Status ordinals present in a Parquet file (msglog.md §7.1).
type StatusMask uint32

// With returns a StatusMask with s set.
func (m StatusMask) With(s Status) StatusMask {
	return m | StatusMask(s.Mask())
}

// Has reports whether s is set in m.
func (m StatusMask) Has(s Status) bool {
	mask := s.Mask()
	return mask != 0 && (uint32(m)&mask) != 0
}
