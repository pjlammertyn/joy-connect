// SPDX-License-Identifier: MPL-2.0

package ids

import (
	"sync"
	"testing"
	"time"

	"github.com/pjlammertyn/joy-connect/internal/clock"
	"github.com/pjlammertyn/joy-connect/internal/rnd"
)

func TestULIDFormatAndTimestamp(t *testing.T) {
	now := time.Date(2026, 12, 11, 21, 30, 0, 123000000, time.UTC)
	fc := clock.NewFake(now)
	gen := NewGenerator(fc, rnd.NewSeeded(1))

	u, err := gen.New()
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	if len(u) != 26 {
		t.Fatalf("len(ULID) = %d, want 26", len(u))
	}
	if u.IsZero() {
		t.Fatal("IsZero() = true for generated ULID")
	}

	parsed, err := ParseULID(string(u))
	if err != nil {
		t.Fatalf("ParseULID(%q): %v", u, err)
	}
	if parsed != u {
		t.Fatalf("parsed = %q, want %q", parsed, u)
	}

	ts, err := parsed.Time()
	if err != nil {
		t.Fatalf("Time(): %v", err)
	}
	if !ts.Equal(now.Truncate(time.Millisecond)) {
		t.Fatalf("Time() = %v, want %v", ts, now.Truncate(time.Millisecond))
	}
}

func TestULIDMonotonicWithinSameMSAndStepBack(t *testing.T) {
	start := time.Date(2026, 12, 11, 21, 30, 0, 0, time.UTC)
	fc := clock.NewFake(start)
	gen := NewGenerator(fc, rnd.NewSeeded(99))

	prev, err := gen.New()
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	for i := 0; i < 500; i++ {
		if i == 250 {
			// Simulate wall clock stepping backwards.
			fc.Set(start.Add(-10 * time.Second))
		}
		cur, err := gen.New()
		if err != nil {
			t.Fatalf("New() at %d: %v", i, err)
		}
		if cur <= prev {
			t.Fatalf("non-monotonic ULID at %d: prev=%s cur=%s", i, prev, cur)
		}
		prev = cur
	}
}

func TestULIDConcurrentUniqueness(t *testing.T) {
	gen := NewGenerator(clock.Real(), rnd.Crypto())
	const workers = 8
	const perWorker = 250

	results := make(chan ULID, workers*perWorker)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var last ULID
			for i := 0; i < perWorker; i++ {
				u, err := gen.New()
				if err != nil {
					t.Errorf("New(): %v", err)
					return
				}
				if u <= last {
					t.Errorf("goroutine saw non-monotonic ULID: %s <= %s", u, last)
				}
				last = u
				results <- u
			}
		}()
	}
	wg.Wait()
	close(results)

	seen := make(map[ULID]struct{}, workers*perWorker)
	for u := range results {
		if _, dup := seen[u]; dup {
			t.Fatalf("duplicate ULID generated: %s", u)
		}
		seen[u] = struct{}{}
	}
}

func TestParseULIDInvalid(t *testing.T) {
	invalid := []string{
		"",
		"short",
		"01ARZ3NDEKTSV4RRFFQ69G5FAVX", // length 27
		"01ARZ3NDEKTSV4RRFFQ69G5FAI",  // invalid Crockford char 'I'
		"01ARZ3NDEKTSV4RRFFQ69G5FAL",  // invalid Crockford char 'L'
		"01ARZ3NDEKTSV4RRFFQ69G5FAO",  // invalid Crockford char 'O'
		"01ARZ3NDEKTSV4RRFFQ69G5FAU",  // invalid Crockford char 'U'
		"80000000000000000000000000",  // overflow (> '7')
	}
	for _, s := range invalid {
		if _, err := ParseULID(s); err == nil {
			t.Errorf("ParseULID(%q) succeeded, expected error", s)
		}
	}

	if !(ULID("")).IsZero() {
		t.Fatal("empty ULID should report IsZero() = true")
	}
}
