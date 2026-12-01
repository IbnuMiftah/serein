package auth

import (
	"context"
	"crypto/rand"
	"net/netip"
	"sync"
	"testing"
	"time"

	"serein/backend/internal/crypto"
	"serein/backend/internal/testdb"
)

func newTestHMAC(t *testing.T) *crypto.Hasher {
	t.Helper()
	master := make([]byte, crypto.KeySize)
	if _, err := rand.Read(master); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	h, err := crypto.NewHasher(master)
	if err != nil {
		t.Fatalf("NewHasher: %v", err)
	}
	return h
}

func TestThrottleIPKeyNormalisation(t *testing.T) {
	cases := []struct {
		name string
		ip   netip.Addr
		want string
	}{
		{"invalid", netip.Addr{}, "unknown"},
		{"ipv4", netip.MustParseAddr("192.0.2.10"), "192.0.2.10"},
		{"ipv4_mapped_v6", netip.MustParseAddr("::ffff:192.0.2.10"), "192.0.2.10"},
		{"ipv6_masked_64_a", netip.MustParseAddr("2001:db8:abcd:1234::1"), "2001:db8:abcd:1234::/64"},
		{"ipv6_masked_64_b", netip.MustParseAddr("2001:db8:abcd:1234:ffff::99"), "2001:db8:abcd:1234::/64"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := throttleIPKey(tc.ip); got != tc.want {
				t.Fatalf("throttleIPKey(%v) = %q, want %q", tc.ip, got, tc.want)
			}
		})
	}
}

func TestThrottleConcurrencyAtomicSingleLock(t *testing.T) {
	db := testdb.New(t)
	ctx := context.Background()
	keyed := newTestHMAC(t)
	pol := DefaultThrottlePolicy()
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

	acctKey, _, err := computeThrottleKeys(keyed, "race@example.com", netip.MustParseAddr("198.51.100.5"))
	if err != nil {
		t.Fatalf("computeThrottleKeys: %v", err)
	}

	const workers = 50
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := recordThrottleFailure(ctx, db.App, throttleKindAccount, acctKey, pol.AccountMaxFailures, pol, now); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent recordThrottleFailure: %v", err)
	}

	var (
		failures    int
		lockCount   int
		lockedUntil *time.Time
	)
	if err := db.Admin.QueryRow(
		ctx,
		`SELECT failures, lock_count, locked_until FROM login_throttle WHERE kind = 'account' AND key_hash = $1`,
		acctKey,
	).Scan(&failures, &lockCount, &lockedUntil); err != nil {
		t.Fatalf("querying throttle row: %v", err)
	}

	if lockCount != 1 {
		t.Fatalf("lock_count = %d, want 1 (parallel failures must not inflate lock_count)", lockCount)
	}
	if lockedUntil == nil {
		t.Fatalf("locked_until is nil, want ~now+15m")
	}
	diff := lockedUntil.Sub(now)
	if diff < 14*time.Minute+59*time.Second || diff > 15*time.Minute+1*time.Second {
		t.Fatalf("locked_until - now = %v, want 15m", diff)
	}
	if failures < 0 || failures > 4 {
		t.Fatalf("failures = %d, want 0..4", failures)
	}
}

func TestThrottleEscalationAndCap(t *testing.T) {
	db := testdb.New(t)
	ctx := context.Background()
	keyed := newTestHMAC(t)
	pol := DefaultThrottlePolicy()
	clock := NewFakeClock(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC))

	acctKey, ipKey, err := computeThrottleKeys(keyed, "escalate@example.com", netip.MustParseAddr("198.51.100.6"))
	if err != nil {
		t.Fatalf("computeThrottleKeys: %v", err)
	}

	wantLocks := []time.Duration{
		15 * time.Minute,
		30 * time.Minute,
		1 * time.Hour,
		2 * time.Hour,
		4 * time.Hour,
		8 * time.Hour,
		24 * time.Hour,
		24 * time.Hour,
	}

	for idx, want := range wantLocks {
		for f := 0; f < pol.AccountMaxFailures; f++ {
			if err := recordThrottleFailure(ctx, db.App, throttleKindAccount, acctKey, pol.AccountMaxFailures, pol, clock.Now()); err != nil {
				t.Fatalf("lock #%d failure %d: %v", idx+1, f+1, err)
			}
		}

		blk, err := checkThrottleLocks(ctx, db.App, acctKey, ipKey, clock.Now())
		if err != nil {
			t.Fatalf("checkThrottleLocks: %v", err)
		}
		if !blk.blocked || blk.scope != throttleKindAccount {
			t.Fatalf("lock #%d: blocked=%v scope=%q, want blocked=true scope=account", idx+1, blk.blocked, blk.scope)
		}
		if blk.retryAfter != want {
			t.Fatalf("lock #%d: retryAfter = %v, want %v", idx+1, blk.retryAfter, want)
		}

		clock.Advance(want + time.Second)
	}
}
