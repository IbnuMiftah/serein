package rbac

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"serein/backend/internal/audit"
	"serein/backend/internal/crypto"
	"serein/backend/internal/testdb"
)

type testFakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func newTestFakeClock(t time.Time) *testFakeClock { return &testFakeClock{t: t} }

func (c *testFakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *testFakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type spySessionRevoker struct {
	mu      sync.Mutex
	revoked []string
}

func (s *spySessionRevoker) RevokeUserSessionsForRoleChange(_ context.Context, userID string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revoked = append(s.revoked, userID)
	return 2, nil
}

func (s *spySessionRevoker) calls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := make([]string, len(s.revoked))
	copy(cp, s.revoked)
	return cp
}

type roleReqTestEnv struct {
	db      *testdb.Env
	authz   *Authorizer
	audApp  *audit.Logger
	audAdm  *audit.Logger
	revoker *spySessionRevoker
	clock   *testFakeClock
	svc     *RoleRequestService
}

func newRoleReqTestEnv(t *testing.T) *roleReqTestEnv {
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
	audApp := audit.New(db.App, keys, log)
	audAdm := audit.New(db.Admin, keys, log)
	authz := NewAuthorizer(db.App, audApp, nil, log)
	revoker := &spySessionRevoker{}
	// Align initial clock with real UTC time so PostgreSQL's rcr_guard (OLD.expires_at <= now())
	// agrees that fresh +72h requests are not expired.
	clock := newTestFakeClock(time.Now().UTC().Truncate(time.Second))
	svc := NewRoleRequestService(db.App, authz, audApp, revoker, clock, log)

	return &roleReqTestEnv{
		db:      db,
		authz:   authz,
		audApp:  audApp,
		audAdm:  audAdm,
		revoker: revoker,
		clock:   clock,
		svc:     svc,
	}
}

func (e *roleReqTestEnv) insertUser(t *testing.T, email, name string, roles []string) Subject {
	t.Helper()
	ctx := context.Background()
	var uid string
	if err := e.db.Admin.QueryRow(ctx, `
		INSERT INTO users (email, display_name, status, email_verified_at)
		VALUES ($1, $2, 'active', $3::timestamptz) RETURNING id::text`,
		email, name, e.clock.Now(),
	).Scan(&uid); err != nil {
		t.Fatalf("insert user %s: %v", email, err)
	}
	for _, r := range roles {
		if _, err := e.db.Admin.Exec(ctx, `INSERT INTO role_assignments (user_id, role) VALUES ($1, $2)`, uid, r); err != nil {
			t.Fatalf("insert role %s for %s: %v", r, email, err)
		}
	}
	return Subject{
		UserID:      uid,
		DisplayName: name,
		IP:          netip.MustParseAddr("198.51.100.10"),
	}
}

func TestRoleRequestGrantAndRevokeLifecycle(t *testing.T) {
	env := newRoleReqTestEnv(t)
	ctx := context.Background()

	alice := env.insertUser(t, "alice@example.com", "Alice Member", []string{"member"})
	officer := env.insertUser(t, "sec@example.com", "Security Officer", []string{"member", "security_officer"})
	admin := env.insertUser(t, "admin@example.com", "Admin User", []string{"member", "admin"})

	// 1. Alice requests auditor role for herself.
	req, err := env.svc.CreateRequest(ctx, CreateRequestInput{
		Requester: alice,
		TargetID:  alice.UserID,
		Role:      RoleAuditor,
		Action:    ActionGrant,
		Reason:    "Assigned to quarterly audit log review rotation.",
	})
	if err != nil {
		t.Fatalf("CreateRequest(grant): %v", err)
	}
	if req.Status != StatusPending {
		t.Fatalf("status = %q, want pending", req.Status)
	}

	// 2. Security officer approves -> applied, sessions revoked, live RBAC grants audit:read.
	applied, err := env.svc.Approve(ctx, officer, req.ID, "Approved for Q4 review.")
	if err != nil {
		t.Fatalf("Approve(grant): %v", err)
	}
	if applied.Status != StatusApplied || applied.DecidedBy != officer.UserID {
		t.Fatalf("unexpected approved request: %+v", applied)
	}
	if !slices.Equal(env.revoker.calls(), []string{alice.UserID}) {
		t.Fatalf("expected session revocation for alice, got %v", env.revoker.calls())
	}
	if _, err := env.authz.Authorize(ctx, alice, "GET /audit", PermAuditRead); err != nil {
		t.Fatalf("alice should now have audit:read, got err: %v", err)
	}

	// 3. Admin requests revoking Alice's auditor role; security officer approves -> revoked immediately.
	revReq, err := env.svc.CreateRequest(ctx, CreateRequestInput{
		Requester: admin,
		TargetID:  alice.UserID,
		Role:      RoleAuditor,
		Action:    ActionRevoke,
		Reason:    "Audit rotation completed; removing temporary auditor role.",
	})
	if err != nil {
		t.Fatalf("CreateRequest(revoke): %v", err)
	}
	if _, err := env.svc.Approve(ctx, officer, revReq.ID, "Confirmed rotation end."); err != nil {
		t.Fatalf("Approve(revoke): %v", err)
	}
	if _, err := env.authz.Authorize(ctx, alice, "GET /audit", PermAuditRead); !errors.Is(err, ErrForbidden) {
		t.Fatalf("alice after revoke: err = %v, want ErrForbidden", err)
	}
	if len(env.revoker.calls()) != 2 {
		t.Fatalf("expected 2 session revocations (grant + revoke), got %d", len(env.revoker.calls()))
	}
}

func TestSeparationOfDutiesAndSecurityOfficerRule(t *testing.T) {
	env := newRoleReqTestEnv(t)
	ctx := context.Background()

	officer1 := env.insertUser(t, "sec1@example.com", "Officer One", []string{"member", "security_officer"})
	officer2 := env.insertUser(t, "sec2@example.com", "Officer Two", []string{"member", "security_officer"})
	admin := env.insertUser(t, "admin@example.com", "Admin One", []string{"member", "admin"})
	member := env.insertUser(t, "bob@example.com", "Bob Member", []string{"member"})

	// Case A (Demo Story 3): Security officer requests admin role for self -> CANNOT self-approve.
	reqSelf, err := env.svc.CreateRequest(ctx, CreateRequestInput{
		Requester: officer1,
		TargetID:  officer1.UserID,
		Role:      RoleAdmin,
		Action:    ActionGrant,
		Reason:    "Need temporary admin access for emergency containment.",
	})
	if err != nil {
		t.Fatalf("CreateRequest: %v", err)
	}
	if _, err := env.svc.Approve(ctx, officer1, reqSelf.ID, "self-approve"); !errors.Is(err, ErrSeparationOfDuties) {
		t.Fatalf("self-approve err = %v, want ErrSeparationOfDuties", err)
	}

	// Verify SoD violation was audited.
	events, err := env.audAdm.List(ctx, audit.Filter{ActionPrefix: "role.request.sod"})
	if err != nil || len(events) == 0 {
		t.Fatalf("expected role.request.sod_violation audit event, got err=%v events=%v", err, events)
	}

	// Case B: Because requester/target is a security_officer, another security_officer CANNOT approve;
	// an admin MUST approve instead (SPEC.md Appendix B).
	if _, err := env.svc.Approve(ctx, officer2, reqSelf.ID, "peer officer"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("peer security_officer approving security_officer request: err = %v, want ErrForbidden", err)
	}
	if _, err := env.svc.Approve(ctx, admin, reqSelf.ID, "admin approved"); err != nil {
		t.Fatalf("admin approving security_officer request failed: %v", err)
	}

	// Case C: Non-security_officer request (member -> auditor) CANNOT be approved by admin;
	// must be approved by security_officer.
	reqMem, err := env.svc.CreateRequest(ctx, CreateRequestInput{
		Requester: member,
		TargetID:  member.UserID,
		Role:      RoleAuditor,
		Action:    ActionGrant,
		Reason:    "Requesting auditor access for compliance verification.",
	})
	if err != nil {
		t.Fatalf("CreateRequest(member): %v", err)
	}
	if _, err := env.svc.Approve(ctx, admin, reqMem.ID, "admin tries"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("admin approving member request: err = %v, want ErrForbidden", err)
	}
	// Target (member) cannot approve even if they somehow tried.
	if _, err := env.svc.Approve(ctx, member, reqMem.ID, "target tries"); !errors.Is(err, ErrSeparationOfDuties) {
		t.Fatalf("target self-approve: err = %v, want ErrSeparationOfDuties", err)
	}
}

func TestDatabaseEnforcesSoDAndPrivilegedGrantDirectly(t *testing.T) {
	env := newRoleReqTestEnv(t)
	ctx := context.Background()

	// Give the user both security_officer and admin so rcr_guard passes the role check
	// and PostgreSQL hits the rcr_separation_of_duties CHECK constraint (23514) directly.
	officer := env.insertUser(t, "sec@example.com", "Officer", []string{"member", "security_officer", "admin"})
	member := env.insertUser(t, "bob@example.com", "Bob", []string{"member"})

	// 1. Direct SQL INSERT into role_assignments as serein_app without an approved request must fail (ra_guard -> 42501).
	_, err := env.db.App.Exec(
		ctx,
		`INSERT INTO role_assignments (user_id, role) VALUES ($1, 'admin')`,
		member.UserID,
	)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("direct privileged INSERT via serein_app: err = %v, want SQLSTATE 42501", err)
	}

	// 2. Direct SQL self-approval on role_change_requests must fail (rcr_separation_of_duties -> 23514).
	req, err := env.svc.CreateRequest(ctx, CreateRequestInput{
		Requester: officer,
		TargetID:  officer.UserID,
		Role:      RoleAdmin,
		Action:    ActionGrant,
		Reason:    "Testing direct SQL separation of duties enforcement.",
	})
	if err != nil {
		t.Fatalf("CreateRequest: %v", err)
	}
	_, err = env.db.App.Exec(
		ctx,
		`UPDATE role_change_requests SET status = 'approved', decided_by = $2, decided_at = now() WHERE id = $1`,
		req.ID,
		officer.UserID,
	)
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
		t.Fatalf("direct SQL self-approval: err = %v, want SQLSTATE 23514", err)
	}
}

func TestRoleRequestExpiryRejectCancelAndValidation(t *testing.T) {
	env := newRoleReqTestEnv(t)
	ctx := context.Background()

	alice := env.insertUser(t, "alice@example.com", "Alice", []string{"member"})
	bob := env.insertUser(t, "bob@example.com", "Bob", []string{"member"})
	officer := env.insertUser(t, "sec@example.com", "Officer", []string{"member", "security_officer"})

	// Non-admin cannot request a role on behalf of another user.
	if _, err := env.svc.CreateRequest(ctx, CreateRequestInput{
		Requester: alice,
		TargetID:  bob.UserID,
		Role:      RoleAuditor,
		Action:    ActionGrant,
		Reason:    "Alice trying to request auditor on behalf of Bob.",
	}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("member requesting for other: err = %v, want ErrForbidden", err)
	}

	// Invalid inputs: requesting member, bad action, short reason.
	if _, err := env.svc.CreateRequest(ctx, CreateRequestInput{
		Requester: alice, Role: RoleMember, Action: ActionGrant, Reason: "Valid length reason text.",
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("requesting member: err = %v, want ErrInvalidInput", err)
	}
	if _, err := env.svc.CreateRequest(ctx, CreateRequestInput{
		Requester: alice, Role: RoleAuditor, Action: ActionGrant, Reason: "too short",
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("short reason: err = %v, want ErrInvalidInput", err)
	}

	// Cancel: non-requester denied; requester succeeds; cannot approve after cancel.
	reqCancel, err := env.svc.CreateRequest(ctx, CreateRequestInput{
		Requester: alice, Role: RoleAuditor, Action: ActionGrant, Reason: "Will be cancelled by requester shortly.",
	})
	if err != nil {
		t.Fatalf("CreateRequest(cancel): %v", err)
	}
	if _, err := env.svc.Cancel(ctx, bob, reqCancel.ID); !errors.Is(err, ErrForbidden) {
		t.Fatalf("non-requester cancel: err = %v, want ErrForbidden", err)
	}
	if _, err := env.svc.Cancel(ctx, alice, reqCancel.ID); err != nil {
		t.Fatalf("requester cancel failed: %v", err)
	}
	if _, err := env.svc.Approve(ctx, officer, reqCancel.ID, "too late"); !errors.Is(err, ErrConflict) {
		t.Fatalf("approve cancelled request: err = %v, want ErrConflict", err)
	}

	// Reject closes the request permanently.
	reqReject, err := env.svc.CreateRequest(ctx, CreateRequestInput{
		Requester: alice, Role: RoleAdmin, Action: ActionGrant, Reason: "Requesting admin access without justification.",
	})
	if err != nil {
		t.Fatalf("CreateRequest(reject): %v", err)
	}
	if _, err := env.svc.Reject(ctx, officer, reqReject.ID, "Insufficient need."); err != nil {
		t.Fatalf("Reject failed: %v", err)
	}
	if _, err := env.svc.Approve(ctx, officer, reqReject.ID, "retry"); !errors.Is(err, ErrConflict) {
		t.Fatalf("approve rejected request: err = %v, want ErrConflict", err)
	}

	// Auto-expiry after 72h: FakeClock advances 73h -> Approve returns ErrRequestExpired, ExpirePending sweeps remaining.
	reqExp1, err := env.svc.CreateRequest(ctx, CreateRequestInput{
		Requester: alice, Role: RoleAuditor, Action: ActionGrant, Reason: "Testing 72-hour request auto-expiry on approve.",
	})
	if err != nil {
		t.Fatalf("CreateRequest(exp1): %v", err)
	}
	reqExp2, err := env.svc.CreateRequest(ctx, CreateRequestInput{
		Requester: bob, Role: RoleAuditor, Action: ActionGrant, Reason: "Testing 72-hour request auto-expiry sweep job.",
	})
	if err != nil {
		t.Fatalf("CreateRequest(exp2): %v", err)
	}
	_ = reqExp2

	env.clock.Advance(73 * time.Hour)
	if _, err := env.svc.Approve(ctx, officer, reqExp1.ID, "late"); !errors.Is(err, ErrRequestExpired) {
		t.Fatalf("approve expired request: err = %v, want ErrRequestExpired", err)
	}
	n, err := env.svc.ExpirePending(ctx)
	if err != nil || n != 1 {
		t.Fatalf("ExpirePending = (%d, %v), want (1, nil)", n, err)
	}
}
