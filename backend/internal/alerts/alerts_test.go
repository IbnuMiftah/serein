package alerts

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"

	"serein/backend/internal/audit"
	"serein/backend/internal/crypto"
	"serein/backend/internal/rbac"
	"serein/backend/internal/testdb"
)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newFakeClock(t time.Time) *fakeClock { return &fakeClock{t: t} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type spyNotifier struct {
	mu             sync.Mutex
	officerAlerts  []Alert
	adminEscalated []Alert
}

func (n *spyNotifier) NotifySecurityOfficers(_ context.Context, a Alert) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.officerAlerts = append(n.officerAlerts, a)
	return nil
}

func (n *spyNotifier) NotifyAdminsEscalation(_ context.Context, a Alert) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.adminEscalated = append(n.adminEscalated, a)
	return nil
}

type alertsTestEnv struct {
	db       *testdb.Env
	notifier *spyNotifier
	clock    *fakeClock
	svc      *Service
}

func newAlertsTestEnv(t *testing.T) *alertsTestEnv {
	t.Helper()
	db := testdb.New(t)
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	kek := make([]byte, crypto.KeySize)
	if _, err := rand.Read(kek); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	keys, err := crypto.NewKeyRing("k1", map[string][]byte{"k1": kek})
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	aud := audit.New(db.App, keys, log)
	clk := newFakeClock(time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC))
	notifier := &spyNotifier{}
	svc := NewService(db.App, aud, notifier, clk, log)

	return &alertsTestEnv{db: db, notifier: notifier, clock: clk, svc: svc}
}

func (e *alertsTestEnv) insertActor(t *testing.T, email, name string, roles []rbac.Role) Actor {
	t.Helper()
	ctx := context.Background()
	var uid string
	if err := e.db.Admin.QueryRow(ctx, `
		INSERT INTO users (email, display_name, status, email_verified_at)
		VALUES ($1, $2, 'active', $3::timestamptz) RETURNING id::text`,
		email, name, e.clock.Now(),
	).Scan(&uid); err != nil {
		t.Fatalf("insert user: %v", err)
	}
	return Actor{
		UserID:      uid,
		DisplayName: name,
		IP:          netip.MustParseAddr("198.51.100.30"),
		Roles:       roles,
	}
}

func TestAlertRulesAllSixAndThresholds(t *testing.T) {
	// Below-threshold signals must NOT trigger.
	if _, ok := EvaluateSignal(Signal{Rule: RuleRepeatedLoginFailures, Count: 4}); ok {
		t.Fatalf("4 login failures should not trigger alert")
	}
	if _, ok := EvaluateSignal(Signal{Rule: RuleBulkDataAccess, Count: 50}); ok {
		t.Fatalf("50 records should not trigger bulk data access alert")
	}

	cases := []struct {
		name         string
		sig          Signal
		wantSeverity Severity
	}{
		{"repeated_login_failures", Signal{Rule: RuleRepeatedLoginFailures, Count: 5}, SeverityWarning},
		{"refresh_token_reuse", Signal{Rule: RuleRefreshTokenReuse, Subject: "session-1"}, SeverityCritical},
		{"privilege_escalation_attempt", Signal{Rule: RulePrivilegeEscalationAttempt, Subject: "req-1"}, SeverityCritical},
		{"audit_chain_broken", Signal{Rule: RuleAuditChainBroken, Details: map[string]any{"row_id": 42}}, SeverityCritical},
		{"security_config_changed", Signal{Rule: RuleSecurityConfigChanged, Subject: "lockout_threshold"}, SeverityWarning},
		{"bulk_data_access", Signal{Rule: RuleBulkDataAccess, Count: 250}, SeverityWarning},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cand, ok := EvaluateSignal(tc.sig)
			if !ok {
				t.Fatalf("expected rule %s to fire", tc.name)
			}
			if cand.Severity != tc.wantSeverity {
				t.Fatalf("severity = %q, want %q", cand.Severity, tc.wantSeverity)
			}
			if cand.Title == "" {
				t.Fatalf("alert title is empty")
			}
		})
	}
}

func TestAlertEscalationAfter15MinutesAndAckStopsEscalation(t *testing.T) {
	env := newAlertsTestEnv(t)
	ctx := context.Background()

	officer := env.insertActor(t, "sec@example.com", "Officer", []rbac.Role{rbac.RoleMember, rbac.RoleSecurityOfficer})
	admin := env.insertActor(t, "admin@example.com", "Admin", []rbac.Role{rbac.RoleMember, rbac.RoleAdmin})
	auditor := env.insertActor(t, "aud@example.com", "Auditor", []rbac.Role{rbac.RoleMember, rbac.RoleAuditor})
	member := env.insertActor(t, "mem@example.com", "Member", []rbac.Role{rbac.RoleMember})

	// Raise 2 alerts: one will be acknowledged in time, one will escalate after 15m.
	aAck, fired, err := env.svc.EvaluateAndRaise(ctx, Signal{Rule: RuleRefreshTokenReuse, Subject: "sid-1"})
	if err != nil || !fired {
		t.Fatalf("Raise aAck = (%v, %v)", fired, err)
	}
	aEsc, fired, err := env.svc.EvaluateAndRaise(ctx, Signal{Rule: RulePrivilegeEscalationAttempt, Subject: "req-9"})
	if err != nil || !fired {
		t.Fatalf("Raise aEsc = (%v, %v)", fired, err)
	}
	if len(env.notifier.officerAlerts) != 2 {
		t.Fatalf("expected 2 security_officer notifications, got %d", len(env.notifier.officerAlerts))
	}

	// Before escalation: admin sees 0 alerts and cannot ack; auditor sees 2 read-only; member denied.
	if _, err := env.svc.List(ctx, member, ""); !errors.Is(err, ErrForbidden) {
		t.Fatalf("member List: err = %v, want ErrForbidden", err)
	}
	adminList, err := env.svc.List(ctx, admin, "")
	if err != nil || len(adminList) != 0 {
		t.Fatalf("admin pre-escalation List = (%d, %v), want (0, nil)", len(adminList), err)
	}
	if _, err := env.svc.Acknowledge(ctx, admin, aEsc.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("admin ack before escalation: err = %v, want ErrForbidden", err)
	}
	audList, err := env.svc.List(ctx, auditor, "")
	if err != nil || len(audList) != 2 {
		t.Fatalf("auditor List = (%d, %v), want (2, nil)", len(audList), err)
	}
	if _, err := env.svc.Acknowledge(ctx, auditor, aAck.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("auditor ack: err = %v, want ErrForbidden", err)
	}

	// Officer acknowledges aAck at +5m -> stops its escalation.
	env.clock.Advance(5 * time.Minute)
	if _, err := env.svc.Acknowledge(ctx, officer, aAck.ID); err != nil {
		t.Fatalf("officer Acknowledge(aAck): %v", err)
	}

	// At +14m59s total: nothing due yet.
	env.clock.Advance(9*time.Minute + 59*time.Second)
	esc, err := env.svc.EscalateDue(ctx)
	if err != nil || len(esc) != 0 {
		t.Fatalf("EscalateDue at +14m59s = (%d, %v), want (0, nil)", len(esc), err)
	}

	// At +15m00s total: ONLY aEsc escalates (aAck was already acknowledged).
	env.clock.Advance(1 * time.Second)
	esc, err = env.svc.EscalateDue(ctx)
	if err != nil || len(esc) != 1 || esc[0].ID != aEsc.ID {
		t.Fatalf("EscalateDue at +15m = (%+v, %v), want [aEsc]", esc, err)
	}
	if len(env.notifier.adminEscalated) != 1 {
		t.Fatalf("expected 1 admin escalation notification, got %d", len(env.notifier.adminEscalated))
	}

	// Running EscalateDue again must NOT re-escalate or double-notify.
	esc2, err := env.svc.EscalateDue(ctx)
	if err != nil || len(esc2) != 0 {
		t.Fatalf("second EscalateDue = (%d, %v), want (0, nil)", len(esc2), err)
	}

	// Now admin sees the escalated alert and CAN acknowledge it.
	adminList, err = env.svc.List(ctx, admin, "")
	if err != nil || len(adminList) != 1 || adminList[0].ID != aEsc.ID {
		t.Fatalf("admin post-escalation List = (%+v, %v), want [aEsc]", adminList, err)
	}
	acked, err := env.svc.Acknowledge(ctx, admin, aEsc.ID)
	if err != nil || acked.Status != StatusAcknowledged {
		t.Fatalf("admin Acknowledge(escalated) = (%+v, %v)", acked, err)
	}
}
