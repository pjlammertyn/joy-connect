// SPDX-License-Identifier: MPL-2.0

package clock

import (
	"context"
	"sync"
	"time"

	"github.com/jonboulle/clockwork"
)

// Clock abstracts time queries and timers for deterministic testing.
type Clock interface {
	Now() time.Time
	Since(t time.Time) time.Duration
	Until(t time.Time) time.Duration
	NewTimer(d time.Duration) Timer
	NewTicker(d time.Duration) Ticker
	After(d time.Duration) <-chan time.Time
	Sleep(ctx context.Context, d time.Duration) error
}

// Timer mirrors clockwork.Timer / *time.Timer.
type Timer interface {
	C() <-chan time.Time
	Stop() bool
	Reset(d time.Duration) bool
}

// Ticker mirrors clockwork.Ticker / *time.Ticker.
type Ticker interface {
	C() <-chan time.Time
	Stop()
	Reset(d time.Duration)
}

type realClock struct {
	cw clockwork.Clock
}

// Real returns a Clock backed by clockwork.NewRealClock().
func Real() Clock {
	return realClock{cw: clockwork.NewRealClock()}
}

func (c realClock) Now() time.Time                  { return c.cw.Now().UTC() }
func (c realClock) Since(t time.Time) time.Duration { return c.cw.Since(t) }
func (c realClock) Until(t time.Time) time.Duration { return c.cw.Until(t) }
func (c realClock) NewTimer(d time.Duration) Timer  { return cwTimer{t: c.cw.NewTimer(d)} }
func (c realClock) NewTicker(d time.Duration) Ticker {
	return cwTicker{t: c.cw.NewTicker(d)}
}
func (c realClock) After(d time.Duration) <-chan time.Time { return c.cw.After(d) }

func (c realClock) Sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := c.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C():
		return nil
	}
}

type cwTimer struct{ t clockwork.Timer }

func (r cwTimer) C() <-chan time.Time        { return r.t.Chan() }
func (r cwTimer) Stop() bool                 { return r.t.Stop() }
func (r cwTimer) Reset(d time.Duration) bool { return r.t.Reset(d) }

type cwTicker struct{ t clockwork.Ticker }

func (r cwTicker) C() <-chan time.Time   { return r.t.Chan() }
func (r cwTicker) Stop()                 { r.t.Stop() }
func (r cwTicker) Reset(d time.Duration) { r.t.Reset(d) }

// MonotonicNanos ensures per-flow timestamps never move backward if the wall clock steps back (engine.md §4).
type MonotonicNanos struct {
	mu   sync.Mutex
	last int64
}

// Next returns t.UnixNano(), or last+1 if t.UnixNano() <= last.
func (m *MonotonicNanos) Next(t time.Time) int64 {
	ns := t.UnixNano()
	m.mu.Lock()
	defer m.mu.Unlock()
	if ns <= m.last {
		ns = m.last + 1
	}
	m.last = ns
	return ns
}
