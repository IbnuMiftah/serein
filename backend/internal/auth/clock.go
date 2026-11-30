package auth

import (
	"sync"
	"time"
)

// Clock makes time injectable: production code uses SystemClock, tests use FakeClock and advance it instead of
// sleeping. Every time-dependent decision in this package (expiry, lockout, idle timeout) reads the Clock and
// passes the value to SQL as a parameter, never SQL now().
type Clock interface{ Now() time.Time }

// SystemClock is the real clock.
type SystemClock struct{}

func (SystemClock) Now() time.Time { return time.Now() }

// FakeClock is a manually advanced clock, safe for concurrent use. It is a normal (non-test) type so tests in
// other packages can use it too.
type FakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func NewFakeClock(t time.Time) *FakeClock { return &FakeClock{t: t} }

func (c *FakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *FakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func (c *FakeClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}
