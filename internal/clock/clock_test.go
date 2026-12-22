// SPDX-License-Identifier: MPL-2.0

package clock

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestRealClockSmoke(t *testing.T) {
	c := Real()
	t1 := c.Now()
	if t1.IsZero() {
		t.Fatal("Real().Now() returned zero time")
	}
	if err := c.Sleep(context.Background(), time.Millisecond); err != nil {
		t.Fatalf("Sleep: %v", err)
	}
	if c.Since(t1) < 0 {
		t.Fatalf("Since returned negative duration")
	}
	if c.Until(t1.Add(time.Hour)) <= 0 {
		t.Fatalf("Until future returned non-positive")
	}

	tm := c.NewTimer(time.Millisecond)
	defer tm.Stop()
	<-tm.C()

	tk := c.NewTicker(time.Millisecond)
	defer tk.Stop()
	<-tk.C()

	<-c.After(time.Millisecond)
}

func TestRealClockSleepCancel(t *testing.T) {
	c := Real()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := c.Sleep(ctx, time.Second); err == nil {
		t.Fatal("expected context cancellation error")
	}
}

func TestFakeClockTimerOrderingAndReset(t *testing.T) {
	start := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	fc := NewFake(start)

	var mu sync.Mutex
	var fired []string
	record := func(name string) {
		mu.Lock()
		defer mu.Unlock()
		fired = append(fired, name)
	}

	t1 := fc.NewTimer(10 * time.Millisecond)
	t2 := fc.NewTimer(5 * time.Millisecond)
	t3 := fc.NewTimer(10 * time.Millisecond)
	tCancelled := fc.NewTimer(3 * time.Millisecond)
	if !tCancelled.Stop() {
		t.Fatal("expected Stop() to return true for active timer")
	}
	if tCancelled.Stop() {
		t.Fatal("expected second Stop() to return false")
	}

	// Non-positive duration fires immediately.
	tZero := fc.NewTimer(0)
	select {
	case <-tZero.C():
		record("zero")
	default:
		t.Fatal("expected zero-duration timer to fire immediately")
	}

	fc.Advance(5 * time.Millisecond)
	select {
	case <-t2.C():
		record("t2")
	default:
		t.Fatal("expected t2 to fire at +5ms")
	}
	select {
	case <-t1.C():
		t.Fatal("t1 should not fire at +5ms")
	default:
	}

	// Reset t3 to +20ms from current time (start+5ms -> start+25ms).
	if !t3.Reset(20 * time.Millisecond) {
		t.Fatal("expected Reset on unfired timer to return true")
	}

	fc.Advance(5 * time.Millisecond) // now +10ms
	select {
	case <-t1.C():
		record("t1")
	default:
		t.Fatal("expected t1 to fire at +10ms")
	}
	select {
	case <-t3.C():
		t.Fatal("t3 should not fire until +25ms")
	default:
	}

	fc.Advance(15 * time.Millisecond) // now +25ms
	select {
	case <-t3.C():
		record("t3")
	default:
		t.Fatal("expected t3 to fire at +25ms")
	}
	select {
	case <-tCancelled.C():
		t.Fatal("cancelled timer should never fire")
	default:
	}

	want := []string{"zero", "t2", "t1", "t3"}
	if len(fired) != len(want) {
		t.Fatalf("fired = %v, want %v", fired, want)
	}
	for i := range want {
		if fired[i] != want[i] {
			t.Fatalf("fired[%d] = %s, want %s", i, fired[i], want[i])
		}
	}
}

func TestFakeClockTickerAndSleep(t *testing.T) {
	start := time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)
	fc := NewFake(start)

	tk := fc.NewTicker(100 * time.Millisecond)
	defer tk.Stop()

	fc.Advance(350 * time.Millisecond)
	ticks := 0
	for {
		select {
		case <-tk.C():
			ticks++
		default:
			goto done
		}
	}
done:
	if ticks == 0 {
		t.Fatal("expected at least one tick")
	}

	// Reset ticker to 50ms.
	tk.Reset(50 * time.Millisecond)
	fc.Advance(50 * time.Millisecond)
	select {
	case <-tk.C():
	default:
		t.Fatal("expected tick after Reset(50ms) and Advance(50ms)")
	}
	tk.Stop()

	// Sleep with Waiters check.
	ctx, cancel := context.WithCancel(context.Background())
	doneCh := make(chan error, 1)
	beforeWaiters := fc.Waiters()
	go func() {
		doneCh <- fc.Sleep(ctx, time.Second)
	}()

	// Wait briefly until timer is registered.
	deadline := time.Now().Add(time.Second)
	for fc.Waiters() <= beforeWaiters && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if fc.Waiters() <= beforeWaiters {
		t.Fatal("expected Sleep to register waiter")
	}
	cancel()
	if err := <-doneCh; err == nil {
		t.Fatal("expected canceled Sleep to return error")
	}

	// Sleep completes on Advance.
	doneCh2 := make(chan error, 1)
	beforeWaiters2 := fc.Waiters()
	go func() {
		doneCh2 <- fc.Sleep(context.Background(), 2*time.Second)
	}()
	deadline = time.Now().Add(time.Second)
	for fc.Waiters() <= beforeWaiters2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if fc.Waiters() <= beforeWaiters2 {
		t.Fatal("expected second Sleep to register waiter")
	}
	fc.Advance(2 * time.Second)
	if err := <-doneCh2; err != nil {
		t.Fatalf("expected Sleep to succeed on Advance, got %v", err)
	}

	// Cover Set, After, negative Advance, and non-positive Sleep/Reset.
	fc.Advance(-time.Second)
	beforeSet := fc.Now()
	fc.Set(beforeSet.Add(-5 * time.Second))
	if !fc.Now().Equal(beforeSet.Add(-5 * time.Second)) {
		t.Fatalf("Set backwards failed: got %v", fc.Now())
	}
	afterCh := fc.After(25 * time.Millisecond)
	fc.Set(fc.Now().Add(30 * time.Millisecond))
	select {
	case <-afterCh:
	default:
		t.Fatal("expected After timer to fire on Set forward")
	}
	if err := fc.Sleep(context.Background(), 0); err != nil {
		t.Fatalf("Sleep(0): %v", err)
	}
	rTimer := fc.NewTimer(time.Second)
	rTimer.Reset(0)
	<-rTimer.C()
	if fc.Since(fc.Now().Add(-time.Second)) != time.Second {
		t.Fatal("unexpected Fake.Since")
	}
	if fc.Until(fc.Now().Add(time.Second)) != time.Second {
		t.Fatal("unexpected Fake.Until")
	}
}

func TestMonotonicNanos(t *testing.T) {
	var m MonotonicNanos
	base := time.Unix(1700000000, 500)
	n1 := m.Next(base)
	n2 := m.Next(base)            // equal timestamp
	n3 := m.Next(base.Add(-1000)) // step backwards
	n4 := m.Next(base.Add(5000))  // jump forward
	if !(n1 < n2 && n2 < n3 && n3 < n4) {
		t.Fatalf("expected strictly increasing nanos, got %d, %d, %d, %d", n1, n2, n3, n4)
	}
	if n4 != base.Add(5000).UnixNano() {
		t.Fatalf("expected forward jump to adopt wall clock, got %d", n4)
	}
}
