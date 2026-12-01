package rbac

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"serein/backend/internal/audit"
)

var (
	// ErrUnauthenticated is returned when a protected resource is accessed without a valid subject.
	ErrUnauthenticated = errors.New("rbac: unauthenticated")
	// ErrForbidden is returned when the authenticated subject lacks any required permission.
	ErrForbidden = errors.New("rbac: forbidden")
	// ErrAdminIPDenied is returned when an /admin/* route is called from outside the configured IP allow-list.
	ErrAdminIPDenied = errors.New("rbac: admin ip not allowed")
)

// DB is the minimal pgx interface needed by Authorizer (satisfied by *pgxpool.Pool and pgx.Tx).
type DB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Subject identifies the authenticated caller and request metadata for authorization and auditing.
type Subject struct {
	UserID        string
	DisplayName   string
	SessionID     string
	IP            netip.Addr
	UserAgent     string
	CorrelationID string
	// Roles may be pre-populated by callers/tests; when db is configured on Authorizer,
	// Authorize always reads current active roles from the database so revocations take
	// effect on the very next request.
	Roles []Role
}

// Authorizer enforces deny-by-default RBAC, optional admin IP allow-listing, and audit logging.
type Authorizer struct {
	db            DB
	aud           *audit.Logger
	adminAllowNet []netip.Prefix
	log           *slog.Logger
}

// NewAuthorizer constructs an Authorizer. adminAllowNet may be nil/empty to disable
// IP allow-listing for /admin/* routes.
func NewAuthorizer(db DB, aud *audit.Logger, adminAllowNet []netip.Prefix, log *slog.Logger) *Authorizer {
	if log == nil {
		log = slog.Default()
	}
	var prefixes []netip.Prefix
	if len(adminAllowNet) > 0 {
		prefixes = make([]netip.Prefix, len(adminAllowNet))
		copy(prefixes, adminAllowNet)
	}
	return &Authorizer{
		db:            db,
		aud:           aud,
		adminAllowNet: prefixes,
		log:           log,
	}
}

// LoadActiveRoles queries the database for the active roles of an active, non-deleted user.
// Returns nil, nil if the user does not exist, is not active, or holds no active roles.
func (a *Authorizer) LoadActiveRoles(ctx context.Context, userID string) ([]Role, error) {
	if a.db == nil {
		return nil, errors.New("rbac: database not configured")
	}
	rows, err := a.db.Query(ctx, `
		SELECT ra.role
		  FROM role_assignments ra
		  JOIN users u ON u.id = ra.user_id
		 WHERE ra.user_id = $1
		   AND ra.revoked_at IS NULL
		   AND u.status = 'active'
		   AND u.deleted_at IS NULL
		 ORDER BY ra.role ASC`,
		userID,
	)
	if err != nil {
		return nil, fmt.Errorf("rbac: loading active roles: %w", err)
	}
	defer rows.Close()

	var roles []Role
	for rows.Next() {
		var r string
		if err := rows.Scan(&r); err != nil {
			return nil, fmt.Errorf("rbac: scanning role: %w", err)
		}
		roles = append(roles, Role(r))
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rbac: iterating roles: %w", err)
	}
	slices.Sort(roles)
	return roles, nil
}

// CheckAdminIP enforces the optional /admin/* IP allow-list.
// If no prefixes are configured, all IPs are allowed.
func (a *Authorizer) CheckAdminIP(ctx context.Context, subj Subject, resource string) error {
	if len(a.adminAllowNet) == 0 {
		return nil
	}
	ip := subj.IP
	if ip.IsValid() {
		ip = ip.Unmap()
		for _, pfx := range a.adminAllowNet {
			if pfx.Contains(ip) {
				return nil
			}
		}
	}
	a.recordAudit(ctx, audit.Event{
		ActorID:       subj.UserID,
		ActorName:     actorNameOrUnknown(subj.DisplayName),
		IP:            subj.IP,
		UserAgent:     subj.UserAgent,
		Action:        "authz.admin_ip_denied",
		Resource:      resource,
		Outcome:       audit.OutcomeDenied,
		CorrelationID: subj.CorrelationID,
		Details: map[string]any{
			"reason": "admin_ip_not_allowlisted",
		},
	})
	return ErrAdminIPDenied
}

// Authorize checks whether subj holds at least one of the required permissions for resource.
// When a database is configured, roles are loaded fresh from PostgreSQL so revocations apply
// immediately. Every denial is recorded in the audit log; audit-log reads are also audited.
func (a *Authorizer) Authorize(ctx context.Context, subj Subject, resource string, required ...Permission) ([]Role, error) {
	if len(required) == 0 {
		return nil, ErrForbidden
	}
	for _, p := range required {
		if !IsValidPermission(p) {
			return nil, ErrForbidden
		}
	}
	if len(required) == 1 && required[0] == PermPublic {
		return nil, nil
	}
	if subj.UserID == "" {
		return nil, ErrUnauthenticated
	}

	roles := subj.Roles
	if a.db != nil {
		var err error
		roles, err = a.LoadActiveRoles(ctx, subj.UserID)
		if err != nil {
			return nil, err
		}
	}

	if !RolesHaveAnyPermission(roles, required...) {
		a.recordAudit(ctx, audit.Event{
			ActorID:       subj.UserID,
			ActorName:     actorNameOrUnknown(subj.DisplayName),
			IP:            subj.IP,
			UserAgent:     subj.UserAgent,
			Action:        "authz.denied",
			Resource:      resource,
			Outcome:       audit.OutcomeDenied,
			CorrelationID: subj.CorrelationID,
			Details: map[string]any{
				"required": permissionsToStrings(required),
				"roles":    rolesToStrings(roles),
			},
		})
		return nil, ErrForbidden
	}

	// Reading, verifying, or exporting the audit log is itself audited (SPEC.md 2.3.3).
	for _, p := range required {
		if isAuditReadPermission(p) {
			action := "audit.read"
			if p == PermAuditVerify {
				action = "audit.verify"
			} else if p == PermAuditExport {
				action = "audit.export"
			}
			a.recordAudit(ctx, audit.Event{
				ActorID:       subj.UserID,
				ActorName:     actorNameOrUnknown(subj.DisplayName),
				IP:            subj.IP,
				UserAgent:     subj.UserAgent,
				Action:        action,
				Resource:      resource,
				Outcome:       audit.OutcomeSuccess,
				CorrelationID: subj.CorrelationID,
				Details: map[string]any{
					"roles": rolesToStrings(roles),
				},
			})
			break
		}
	}

	return roles, nil
}

func (a *Authorizer) recordAudit(ctx context.Context, ev audit.Event) {
	if a.aud == nil {
		return
	}
	if _, err := a.aud.Record(ctx, ev); err != nil {
		a.log.ErrorContext(ctx, "failed to record authz audit event", "action", ev.Action, "error", err.Error())
	}
}

func actorNameOrUnknown(name string) string {
	if name == "" {
		return "unknown"
	}
	return name
}

func permissionsToStrings(ps []Permission) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = string(p)
	}
	return out
}

func rolesToStrings(rs []Role) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = string(r)
	}
	return out
}
