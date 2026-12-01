package rbac

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"serein/backend/internal/audit"
	"serein/backend/internal/crypto"
	"serein/backend/internal/testdb"
)

func TestRolePermissionMatrixEveryRouteAndRole(t *testing.T) {
	// Every route category × every role must match SPEC.md Appendix B.
	routes := []struct {
		pattern         string
		perms           []Permission
		member          int
		admin           int
		securityOfficer int
		auditor         int
	}{
		{"GET /healthz", []Permission{PermPublic}, 200, 200, 200, 200},
		{"GET /tasks", []Permission{PermTasksOwn}, 200, 200, 200, 200},
		{"GET /account/me", []Permission{PermAccountSelf}, 200, 200, 200, 200},
		{"POST /roles/requests", []Permission{PermRolesRequest}, 200, 200, 200, 200},
		{"POST /roles/requests/{id}/approve", []Permission{PermRolesApprove}, 403, 200, 200, 403},
		{"GET /admin/users", []Permission{PermUsersRead}, 403, 200, 200, 200},
		{"POST /admin/users/{id}/disable", []Permission{PermUsersContain}, 403, 200, 200, 403},
		// Critical SoD invariant: admin CANNOT read, verify, or export the audit log.
		{"GET /audit", []Permission{PermAuditRead}, 403, 403, 200, 200},
		{"GET /audit/verify", []Permission{PermAuditVerify}, 403, 403, 200, 200},
		{"GET /audit/export", []Permission{PermAuditExport}, 403, 403, 200, 200},
		{"GET /alerts", []Permission{PermAlertsRead, PermAlertsEscalated}, 403, 200, 200, 200},
		{"POST /alerts/{id}/ack", []Permission{PermAlertsAck, PermAlertsEscalated}, 403, 200, 200, 403},
		{"POST /incidents/report", []Permission{PermIncidentsReport}, 200, 200, 200, 200},
		{"GET /incidents", []Permission{PermIncidentsRead}, 403, 403, 200, 200},
		{"PATCH /incidents/{id}", []Permission{PermIncidentsManage}, 403, 403, 200, 403},
		{"GET /reviews", []Permission{PermReviewsRead}, 403, 200, 200, 200},
		{"POST /reviews/{id}/decide", []Permission{PermReviewsDecide}, 403, 403, 200, 403},
		{"GET /overview", []Permission{PermOverviewRead}, 403, 200, 200, 200},
		{"GET /settings", []Permission{PermSettingsRead}, 403, 200, 200, 200},
		// SoD on security settings: admin requests, security_officer approves.
		{"POST /settings/changes", []Permission{PermSettingsRequest}, 403, 200, 403, 403},
		{"POST /settings/changes/{id}/approve", []Permission{PermSettingsApprove}, 403, 403, 200, 403},
		{"POST /training/complete", []Permission{PermTrainingSelf}, 200, 200, 200, 200},
		{"GET /training/report", []Permission{PermTrainingReport}, 403, 200, 200, 200},
	}

	var currentRole Role
	authFn := func(r *http.Request) (Subject, error) {
		if r.Header.Get("Authorization") != "Bearer valid-token" {
			return Subject{}, ErrUnauthenticated
		}
		return Subject{
			UserID:      "00000000-0000-0000-0000-000000000001",
			DisplayName: string(currentRole),
			Roles:       []Role{currentRole},
			IP:          netip.MustParseAddr("198.51.100.1"),
		}, nil
	}

	authz := NewAuthorizer(nil, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	router := NewRouter(authFn, authz)

	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	for _, rt := range routes {
		router.MustHandleFunc(rt.pattern, rt.perms, okHandler)
	}

	// Route enumeration invariant: every registered route must declare >= 1 valid permission.
	registered := router.Routes()
	if len(registered) != len(routes) {
		t.Fatalf("registered %d routes, want %d", len(registered), len(routes))
	}
	for _, r := range registered {
		if len(r.Permissions) == 0 {
			t.Fatalf("route %q has no declared permissions", r.Pattern)
		}
		for _, p := range r.Permissions {
			if !IsValidPermission(p) {
				t.Fatalf("route %q has invalid permission %q", r.Pattern, p)
			}
		}
	}

	for _, tc := range routes {
		parts := strings.SplitN(tc.pattern, " ", 2)
		method, path := parts[0], strings.ReplaceAll(parts[1], "{id}", "123")

		roleExpect := []struct {
			role Role
			want int
		}{
			{RoleMember, tc.member},
			{RoleAdmin, tc.admin},
			{RoleSecurityOfficer, tc.securityOfficer},
			{RoleAuditor, tc.auditor},
		}

		for _, re := range roleExpect {
			t.Run(tc.pattern+"/"+string(re.role), func(t *testing.T) {
				currentRole = re.role
				req := httptest.NewRequest(method, path, nil)
				req.Header.Set("Authorization", "Bearer valid-token")
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req)
				if rec.Code != re.want {
					t.Fatalf("%s as %s: status = %d, want %d (body=%s)", tc.pattern, re.role, rec.Code, re.want, rec.Body.String())
				}
			})
		}

		// Cookie-only / unauthenticated requests to non-public routes must return 401.
		if tc.perms[0] != PermPublic {
			t.Run(tc.pattern+"/cookie_only_unauth", func(t *testing.T) {
				req := httptest.NewRequest(method, path, nil)
				req.Header.Set("Cookie", "session=forged")
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req)
				if rec.Code != http.StatusUnauthorized {
					t.Fatalf("%s cookie-only: status = %d, want 401", tc.pattern, rec.Code)
				}
			})
		}
	}
}

func TestRouterRejectsUnprotectedOrInvalidRoutes(t *testing.T) {
	authz := NewAuthorizer(nil, nil, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	router := NewRouter(nil, authz)
	noop := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {})

	cases := []struct {
		name    string
		pattern string
		perms   []Permission
	}{
		{"empty_pattern", "", []Permission{PermPublic}},
		{"missing_permissions", "GET /tasks", nil},
		{"empty_permissions_slice", "GET /tasks", []Permission{}},
		{"unknown_permission", "GET /tasks", []Permission{"tasks:admin_hack"}},
		{"mixed_public_and_private", "GET /mixed", []Permission{PermPublic, PermTasksOwn}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := router.Register(tc.pattern, tc.perms, noop); err == nil {
				t.Fatalf("Register(%s) succeeded, want error", tc.name)
			}
		})
	}
}

func TestDenyByDefaultUnknownRoleOrPermission(t *testing.T) {
	if RoleHasPermission("superadmin", PermAuditRead) {
		t.Fatalf("unknown role must be denied")
	}
	if RolesHaveAnyPermission([]Role{RoleSecurityOfficer}, Permission("not:registered")) {
		t.Fatalf("unknown permission must be denied")
	}
	if RolesHaveAnyPermission([]Role{RoleSecurityOfficer}) {
		t.Fatalf("empty required permission list must be denied")
	}
}

func TestAdminIPAllowList(t *testing.T) {
	allow := []netip.Prefix{netip.MustParsePrefix("10.10.0.0/16")}
	authz := NewAuthorizer(nil, nil, allow, slog.New(slog.NewTextHandler(io.Discard, nil)))

	var clientIP netip.Addr
	authFn := func(r *http.Request) (Subject, error) {
		return Subject{
			UserID:      "00000000-0000-0000-0000-000000000002",
			DisplayName: "Admin",
			Roles:       []Role{RoleAdmin},
			IP:          clientIP,
		}, nil
	}

	router := NewRouter(authFn, authz)
	router.MustHandleFunc("GET /admin/users", []Permission{PermUsersRead}, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	router.MustHandleFunc("GET /tasks", []Permission{PermTasksOwn}, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	// Outside allow-list: /admin/* is 403, non-admin route /tasks is still 200.
	clientIP = netip.MustParseAddr("203.0.113.9")
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/users", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("disallowed IP on /admin/users: status = %d, want 403", rec.Code)
	}

	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/tasks", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("disallowed IP on /tasks: status = %d, want 200", rec.Code)
	}

	// Inside allow-list: /admin/* succeeds.
	clientIP = netip.MustParseAddr("10.10.5.42")
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/users", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("allowed IP on /admin/users: status = %d, want 200", rec.Code)
	}
}

func TestAuthorizerDatabaseLiveRolesRevocationAndAudit(t *testing.T) {
	db := testdb.New(t)
	ctx := context.Background()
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

	insertUser := func(email, name, status string, roles []string) string {
		t.Helper()
		var verifiedAt any
		if status == "active" {
			verifiedAt = "2026-12-01T10:00:00Z"
		}
		var uid string
		if err := db.Admin.QueryRow(ctx, `
			INSERT INTO users (email, display_name, status, email_verified_at)
			VALUES ($1, $2, $3, $4) RETURNING id::text`,
			email, name, status, verifiedAt,
		).Scan(&uid); err != nil {
			t.Fatalf("insert user: %v", err)
		}
		for _, r := range roles {
			if _, err := db.Admin.Exec(ctx, `INSERT INTO role_assignments (user_id, role) VALUES ($1, $2)`, uid, r); err != nil {
				t.Fatalf("insert role %s: %v", r, err)
			}
		}
		return uid
	}

	adminID := insertUser("admin@example.com", "Admin User", "active", []string{"member", "admin"})
	auditorID := insertUser("auditor@example.com", "Auditor User", "active", []string{"member", "auditor"})
	disabledID := insertUser("disabled@example.com", "Disabled User", "disabled", []string{"security_officer"})
	ip := netip.MustParseAddr("198.51.100.55")

	// Admin cannot read audit log -> ErrForbidden + authz.denied audit row.
	_, err = authz.Authorize(ctx, Subject{UserID: adminID, DisplayName: "Admin User", IP: ip}, "GET /audit", PermAuditRead)
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("admin audit:read err = %v, want ErrForbidden", err)
	}

	// Auditor CAN read audit log -> succeeds + audit.read row recorded.
	roles, err := authz.Authorize(ctx, Subject{UserID: auditorID, DisplayName: "Auditor User", IP: ip}, "GET /audit", PermAuditRead)
	if err != nil {
		t.Fatalf("auditor audit:read failed: %v", err)
	}
	if !slices.Contains(roles, RoleAuditor) {
		t.Fatalf("expected RoleAuditor in %v", roles)
	}

	// Revoking auditor role in DB takes effect immediately on the next call.
	if _, err := db.Admin.Exec(ctx, `UPDATE role_assignments SET revoked_at = now() WHERE user_id = $1 AND role = 'auditor'`, auditorID); err != nil {
		t.Fatalf("revoking auditor role: %v", err)
	}
	_, err = authz.Authorize(ctx, Subject{UserID: auditorID, DisplayName: "Auditor User", IP: ip}, "GET /audit", PermAuditRead)
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("revoked auditor audit:read err = %v, want ErrForbidden", err)
	}

	// Disabled user holding security_officer in role_assignments is still denied.
	_, err = authz.Authorize(ctx, Subject{UserID: disabledID, DisplayName: "Disabled User", IP: ip}, "GET /audit", PermAuditRead)
	if !errors.Is(err, ErrForbidden) {
		t.Fatalf("disabled user audit:read err = %v, want ErrForbidden", err)
	}

	// Verify audit trail captured both authz.denied and audit.read.
	events, err := audAdm.List(ctx, audit.Filter{Limit: 20})
	if err != nil {
		t.Fatalf("audit.List: %v", err)
	}
	actions := make([]string, len(events))
	for i, e := range events {
		actions[i] = e.Action
	}
	if !slices.Contains(actions, "authz.denied") {
		t.Fatalf("missing authz.denied in audit events: %v", actions)
	}
	if !slices.Contains(actions, "audit.read") {
		t.Fatalf("missing audit.read in audit events: %v", actions)
	}
}
