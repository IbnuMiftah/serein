package auth

import (
	"sync"
	"testing"
	"time"
)

func TestFakeClockAdvancesOnlyWhenTold(t *testing.T) {
	start := time.Date(2026, 11, 21, 12, 0, 0, 0, time.UTC)
	c := NewFakeClock(start)
	if !c.Now().Equal(start) || !c.Now().Equal(start) {
		t.Fatal("a fake clock must not move by itself")
	}
	c.Advance(15*time.Minute + time.Second)
	if got := c.Now().Sub(start); got != 15*time.Minute+time.Second {
		t.Fatalf("advance wrong: %v", got)
	}
	c.Set(start)
	if !c.Now().Equal(start) {
		t.Fatal("Set failed")
	}
}

func TestFakeClockIsSafeForConcurrentUse(t *testing.T) {
	c := NewFakeClock(time.Unix(0, 0))
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); c.Advance(time.Second); _ = c.Now() }()
	}
	wg.Wait()
	if got := c.Now().Unix(); got != 50 {
		t.Fatalf("lost updates: %d", got)
	}
}

func TestSystemClockIsReal(t *testing.T) {
	if d := time.Since(SystemClock{}.Now()); d < 0 || d > time.Second {
		t.Fatalf("system clock is off by %v", d)
	}
}
