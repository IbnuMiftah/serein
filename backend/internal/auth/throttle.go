package auth

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"time"

	"serein/backend/internal/crypto"
)

const (
	throttleKindAccount = "account"
	throttleKindIP      = "ip"
)

// TooManyAttemptsError is returned when either the account or IP throttle bucket is locked.
type TooManyAttemptsError struct {
	RetryAfter time.Duration
}

func (e *TooManyAttemptsError) Error() string {
	return "auth: too many attempts"
}

// ThrottlePolicy controls failure windows and escalating lockouts for login throttling.
type ThrottlePolicy struct {
	AccountMaxFailures int
	IPMaxFailures      int
	Window             time.Duration
	LockDurations      []time.Duration
}

// DefaultThrottlePolicy returns Serein's default lockout policy:
// 5 account failures or 20 IP failures within 15m, escalating from 15m up to 24h.
func DefaultThrottlePolicy() ThrottlePolicy {
	return ThrottlePolicy{
		AccountMaxFailures: 5,
		IPMaxFailures:      20,
		Window:             15 * time.Minute,
		LockDurations: []time.Duration{
			15 * time.Minute,
			30 * time.Minute,
			1 * time.Hour,
			2 * time.Hour,
			4 * time.Hour,
			8 * time.Hour,
			24 * time.Hour,
		},
	}
}

func normalizeThrottlePolicy(p ThrottlePolicy) ThrottlePolicy {
	def := DefaultThrottlePolicy()
	if p.AccountMaxFailures <= 0 {
		p.AccountMaxFailures = def.AccountMaxFailures
	}
	if p.IPMaxFailures <= 0 {
		p.IPMaxFailures = def.IPMaxFailures
	}
	if p.Window <= 0 {
		p.Window = def.Window
	}
	if len(p.LockDurations) == 0 {
		p.LockDurations = def.LockDurations
	} else {
		cp := make([]time.Duration, len(p.LockDurations))
		copy(cp, p.LockDurations)
		p.LockDurations = cp
	}
	return p
}

// throttleIPKey normalises client IPs for throttling: IPv4 as-is, IPv6 masked to /64
// (a single residential allocation), and invalid addresses mapped to "unknown".
func throttleIPKey(ip netip.Addr) string {
	if !ip.IsValid() {
		return "unknown"
	}
	ip = ip.Unmap()
	if ip.Is4() {
		return ip.String()
	}
	return netip.PrefixFrom(ip, 64).Masked().String()
}

func computeThrottleKeys(keyed *crypto.Hasher, email string, ip netip.Addr) (accountKey, ipKey []byte, err error) {
	accountKey, err = keyed.SumString(crypto.PurposeLoginThrottle, "account:"+email)
	if err != nil {
		return nil, nil, fmt.Errorf("auth: hashing account throttle key: %w", err)
	}
	ipKey, err = keyed.SumString(crypto.PurposeLoginThrottle, "ip:"+throttleIPKey(ip))
	if err != nil {
		return nil, nil, fmt.Errorf("auth: hashing ip throttle key: %w", err)
	}
	return accountKey, ipKey, nil
}

type throttleBlock struct {
	blocked    bool
	scope      string
	retryAfter time.Duration
	retrySecs  int64
}

func checkThrottleLocks(ctx context.Context, db DB, accountKey, ipKey []byte, now time.Time) (throttleBlock, error) {
	rows, err := db.Query(ctx, `
		SELECT kind, locked_until
		  FROM login_throttle
		 WHERE (kind = 'account' AND key_hash = $1)
		    OR (kind = 'ip' AND key_hash = $2)`,
		accountKey,
		ipKey,
	)
	if err != nil {
		return throttleBlock{}, fmt.Errorf("auth: querying login throttle: %w", err)
	}
	defer rows.Close()

	var (
		maxRem time.Duration
		scope  string
	)
	for rows.Next() {
		var (
			kind        string
			lockedUntil *time.Time
		)
		if err := rows.Scan(&kind, &lockedUntil); err != nil {
			return throttleBlock{}, fmt.Errorf("auth: scanning login throttle: %w", err)
		}
		if lockedUntil == nil || !lockedUntil.After(now) {
			continue
		}
		rem := lockedUntil.Sub(now)
		if rem > maxRem {
			maxRem = rem
			scope = kind
		}
	}
	if err := rows.Err(); err != nil {
		return throttleBlock{}, fmt.Errorf("auth: iterating login throttle: %w", err)
	}
	if maxRem <= 0 {
		return throttleBlock{}, nil
	}

	secs := int64(math.Ceil(maxRem.Seconds()))
	if secs < 1 {
		secs = 1
	}
	return throttleBlock{
		blocked:    true,
		scope:      scope,
		retryAfter: time.Duration(secs) * time.Second,
		retrySecs:  secs,
	}, nil
}

// recordThrottleFailure atomically increments a single throttle bucket in one SQL statement.
// Time is always supplied via the injected Clock parameter (never SQL now()).
// While a row is already locked (locked_until > now), the DO UPDATE WHERE clause skips the
// update so parallel in-flight failures cannot inflate lock_count.
func recordThrottleFailure(
	ctx context.Context,
	db DB,
	kind string,
	keyHash []byte,
	maxFailures int,
	pol ThrottlePolicy,
	now time.Time,
) error {
	lockSecs := make([]float64, len(pol.LockDurations))
	for i, d := range pol.LockDurations {
		lockSecs[i] = d.Seconds()
	}

	_, err := db.Exec(ctx, `
		INSERT INTO login_throttle (kind, key_hash, failures, window_started_at, locked_until, lock_count, updated_at)
		VALUES (
			$1,
			$2,
			CASE WHEN $5::integer <= 1 THEN 0 ELSE 1 END,
			$3::timestamptz,
			CASE WHEN $5::integer <= 1 THEN $3::timestamptz + make_interval(secs => ($6::double precision[])[1]) ELSE NULL END,
			CASE WHEN $5::integer <= 1 THEN 1 ELSE 0 END,
			$3::timestamptz
		)
		ON CONFLICT (kind, key_hash) DO UPDATE SET
			failures = CASE
				WHEN (CASE WHEN login_throttle.window_started_at + make_interval(secs => $4::double precision) <= $3::timestamptz THEN 1 ELSE login_throttle.failures + 1 END) >= $5::integer
					THEN 0
				WHEN login_throttle.window_started_at + make_interval(secs => $4::double precision) <= $3::timestamptz
					THEN 1
				ELSE login_throttle.failures + 1
			END,
			window_started_at = CASE
				WHEN (CASE WHEN login_throttle.window_started_at + make_interval(secs => $4::double precision) <= $3::timestamptz THEN 1 ELSE login_throttle.failures + 1 END) >= $5::integer
					THEN $3::timestamptz
				WHEN login_throttle.window_started_at + make_interval(secs => $4::double precision) <= $3::timestamptz
					THEN $3::timestamptz
				ELSE login_throttle.window_started_at
			END,
			locked_until = CASE
				WHEN (CASE WHEN login_throttle.window_started_at + make_interval(secs => $4::double precision) <= $3::timestamptz THEN 1 ELSE login_throttle.failures + 1 END) >= $5::integer
					THEN $3::timestamptz + make_interval(secs => ($6::double precision[])[LEAST(login_throttle.lock_count + 1, array_length($6::double precision[], 1))])
				ELSE NULL
			END,
			lock_count = CASE
				WHEN (CASE WHEN login_throttle.window_started_at + make_interval(secs => $4::double precision) <= $3::timestamptz THEN 1 ELSE login_throttle.failures + 1 END) >= $5::integer
					THEN login_throttle.lock_count + 1
				ELSE login_throttle.lock_count
			END,
			updated_at = $3::timestamptz
		WHERE login_throttle.locked_until IS NULL OR login_throttle.locked_until <= $3::timestamptz`,
		kind,
		keyHash,
		now.UTC(),
		pol.Window.Seconds(),
		maxFailures,
		lockSecs,
	)
	if err != nil {
		return fmt.Errorf("auth: recording %s login failure: %w", kind, err)
	}
	return nil
}

func clearAccountThrottle(ctx context.Context, db DB, accountKey []byte) error {
	if _, err := db.Exec(
		ctx,
		`DELETE FROM login_throttle WHERE kind = 'account' AND key_hash = $1`,
		accountKey,
	); err != nil {
		return fmt.Errorf("auth: clearing account throttle: %w", err)
	}
	return nil
}
