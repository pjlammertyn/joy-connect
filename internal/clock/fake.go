// SPDX-License-Identifier: MPL-2.0

package clock

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jonboulle/clockwork"
)

// Fake is a deterministic, thread-safe Clock backed by github.com/jonboulle/clockwork.FakeClock.
type Fake struct {
	cw      *clockwork.FakeClock
	mu      sync.Mutex
	offset  time.Duration
	waiters atomic.Int64
}

// NewFake creates a Fake clock initialized at start (converted to UTC).
func NewFake(start time.Time) *Fake {
	return &Fake{cw: clockwork.NewFakeClockAt(start.UTC())}
}

func (f *Fake) Now() time.Time {
	f.mu.Lock()
	off := f.offset
	f.mu.Unlock()
	return f.cw.Now().Add(off).UTC()
}

func (f *Fake) Since(t time.Time) time.Duration {
	return f.Now().Sub(t)
}

func (f *Fake) Until(t time.Time) time.Duration {
	return t.Sub(f.Now())
}

// Waiters returns the number of active timers/tickers registered on this fake clock.
func (f *Fake) Waiters() int {
	return int(f.waiters.Load())
}

// BlockUntil blocks until the underlying clockwork.FakeClock has at least n waiters.
func (f *Fake) BlockUntil(n int) {
	_ = f.cw.BlockUntilContext(context.Background(), n)
}

// Advance moves the fake clock forward by d and fires all due timers/tickers.
func (f *Fake) Advance(d time.Duration) {
	if d < 0 {
		return
	}
	f.cw.Advance(d)
}

// Set moves the fake clock to t (advancing timers when moving forward, or adjusting wall offset on step-back).
func (f *Fake) Set(t time.Time) {
	target := t.UTC()
	cur := f.Now()
	if target.After(cur) {
		f.cw.Advance(target.Sub(cur))
		return
	}
	f.mu.Lock()
	f.offset -= cur.Sub(target)
	f.mu.Unlock()
}

func (f *Fake) NewTimer(d time.Duration) Timer {
	t := f.cw.NewTimer(d)
	if d > 0 {
		f.waiters.Add(1)
	}
	return &fakeTimer{
		parent: f,
		t:      t,
		active: d > 0,
	}
}

func (f *Fake) NewTicker(d time.Duration) Ticker {
	t := f.cw.NewTicker(d)
	f.waiters.Add(1)
	return &fakeTicker{
		parent: f,
		t:      t,
		active: true,
	}
}

func (f *Fake) After(d time.Duration) <-chan time.Time {
	return f.cw.After(d)
}

func (f *Fake) Sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := f.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C():
		return nil
	}
}

type fakeTimer struct {
	parent *Fake
	t      clockwork.Timer
	mu     sync.Mutex
	active bool
}

func (ft *fakeTimer) C() <-chan time.Time { return ft.t.Chan() }

func (ft *fakeTimer) Stop() bool {
	stopped := ft.t.Stop()
	ft.mu.Lock()
	if ft.active {
		ft.active = false
		ft.parent.waiters.Add(-1)
	}
	ft.mu.Unlock()
	return stopped
}

func (ft *fakeTimer) Reset(d time.Duration) bool {
	was := ft.t.Reset(d)
	ft.mu.Lock()
	if d > 0 && !ft.active {
		ft.active = true
		ft.parent.waiters.Add(1)
	} else if d <= 0 && ft.active {
		ft.active = false
		ft.parent.waiters.Add(-1)
	}
	ft.mu.Unlock()
	return was
}

type fakeTicker struct {
	parent *Fake
	t      clockwork.Ticker
	mu     sync.Mutex
	active bool
}

func (ft *fakeTicker) C() <-chan time.Time { return ft.t.Chan() }

func (ft *fakeTicker) Stop() {
	ft.t.Stop()
	ft.mu.Lock()
	if ft.active {
		ft.active = false
		ft.parent.waiters.Add(-1)
	}
	ft.mu.Unlock()
}

func (ft *fakeTicker) Reset(d time.Duration) {
	ft.t.Reset(d)
}
