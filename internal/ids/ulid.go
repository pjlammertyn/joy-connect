// SPDX-License-Identifier: MPL-2.0

package ids

import (
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/oklog/ulid/v2"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/rnd"
)

// ULID is a 26-character Crockford Base32 universally unique lexicographically sortable identifier.
type ULID string

// IsZero reports whether the ULID is empty.
func (u ULID) IsZero() bool {
	return u == ""
}

// String returns the canonical string form of the ULID.
func (u ULID) String() string {
	return string(u)
}

// Time extracts the embedded UTC millisecond timestamp from the ULID.
func (u ULID) Time() (time.Time, error) {
	parsed, err := ulid.ParseStrict(string(u))
	if err != nil {
		return time.Time{}, fmt.Errorf("invalid ULID %q: %w", u, err)
	}
	return ulid.Time(parsed.Time()).UTC(), nil
}

// ParseULID validates and canonicalizes (uppercase) a ULID string via oklog/ulid/v2.
func ParseULID(s string) (ULID, error) {
	if len(s) != ulid.EncodedSize {
		return "", fmt.Errorf("invalid ULID length %d (want %d)", len(s), ulid.EncodedSize)
	}
	upper := strings.ToUpper(s)
	parsed, err := ulid.ParseStrict(upper)
	if err != nil {
		return "", fmt.Errorf("parse ULID %q: %w", s, err)
	}
	return ULID(parsed.String()), nil
}

// Generator produces strictly monotonic ULIDs per instance using injected Clock and Source.
type Generator struct {
	clk     clock.Clock
	entropy io.Reader
	mu      sync.Mutex
	lastMS  uint64
	hasLast bool
}

// NewGenerator constructs a monotonic ULID Generator. Nil clk/src default to Real/Crypto.
func NewGenerator(clk clock.Clock, src rnd.Source) *Generator {
	if clk == nil {
		clk = clock.Real()
	}
	if src == nil {
		src = rnd.Crypto()
	}
	return &Generator{
		clk:     clk,
		entropy: ulid.Monotonic(src, 0),
	}
}

// New generates the next monotonic ULID, clamping timestamp regressions so step-backs stay monotonic.
func (g *Generator) New() (ULID, error) {
	now := g.clk.Now().UTC()
	var ms uint64
	if !now.Before(time.UnixMilli(0)) {
		ms = ulid.Timestamp(now)
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	if g.hasLast && ms < g.lastMS {
		ms = g.lastMS
	}
	id, err := ulid.New(ms, g.entropy)
	if err != nil {
		return "", fmt.Errorf("generate ULID: %w", err)
	}
	g.lastMS = ms
	g.hasLast = true
	return ULID(id.String()), nil
}
