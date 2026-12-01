package rbac

import "slices"

// Role is a named role matching the seeded rows in the roles table (000003_rbac.up.sql).
type Role string

const (
	RoleMember          Role = "member"
	RoleAdmin           Role = "admin"
	RoleSecurityOfficer Role = "security_officer"
	RoleAuditor         Role = "auditor"
)

// Permission is a canonical capability name matching x-permission in backend/openapi.yaml.
type Permission string

const (
	PermPublic          Permission = "public"
	PermAccountSelf     Permission = "account:self"
	PermTasksOwn        Permission = "tasks:own"
	PermUsersRead       Permission = "users:read"
	PermUsersContain    Permission = "users:contain"
	PermRolesRequest    Permission = "roles:request"
	PermRolesApprove    Permission = "roles:approve"
	PermAuditRead       Permission = "audit:read"
	PermAuditVerify     Permission = "audit:verify"
	PermAuditExport     Permission = "audit:export"
	PermAlertsRead      Permission = "alerts:read"
	PermAlertsAck       Permission = "alerts:ack"
	PermAlertsEscalated Permission = "alerts:escalated"
	PermIncidentsReport Permission = "incidents:report"
	PermIncidentsRead   Permission = "incidents:read"
	PermIncidentsManage Permission = "incidents:manage"
	PermReviewsRead     Permission = "reviews:read"
	PermReviewsDecide   Permission = "reviews:decide"
	PermOverviewRead    Permission = "overview:read"
	PermSettingsRead    Permission = "settings:read"
	PermSettingsRequest Permission = "settings:request"
	PermSettingsApprove Permission = "settings:approve"
	PermTrainingSelf    Permission = "training:self"
	PermTrainingReport  Permission = "training:report"
)

// AllRoles returns all defined roles in canonical order.
func AllRoles() []Role {
	return []Role{RoleMember, RoleAdmin, RoleSecurityOfficer, RoleAuditor}
}

// allPermissions is the closed set of permissions recognized by the router and authorizer.
// Any permission not in this map is rejected (deny by default).
var allPermissions = map[Permission]struct{}{
	PermPublic:          {},
	PermAccountSelf:     {},
	PermTasksOwn:        {},
	PermUsersRead:       {},
	PermUsersContain:    {},
	PermRolesRequest:    {},
	PermRolesApprove:    {},
	PermAuditRead:       {},
	PermAuditVerify:     {},
	PermAuditExport:     {},
	PermAlertsRead:      {},
	PermAlertsAck:       {},
	PermAlertsEscalated: {},
	PermIncidentsReport: {},
	PermIncidentsRead:   {},
	PermIncidentsManage: {},
	PermReviewsRead:     {},
	PermReviewsDecide:   {},
	PermOverviewRead:    {},
	PermSettingsRead:    {},
	PermSettingsRequest: {},
	PermSettingsApprove: {},
	PermTrainingSelf:    {},
	PermTrainingReport:  {},
}

// IsValidPermission reports whether p is registered in the permission registry.
func IsValidPermission(p Permission) bool {
	_, ok := allPermissions[p]
	return ok
}

// AllPermissions returns every registered permission sorted lexicographically.
func AllPermissions() []Permission {
	out := make([]Permission, 0, len(allPermissions))
	for p := range allPermissions {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

// rolePermissions encodes the least-privilege matrix from docs/SPEC.md Appendix B.
// Notable invariants:
//   - admin CANNOT read, verify, or export the audit log (separation of duties).
//   - admin requests security settings changes; security_officer approves them.
//   - auditor is strictly read-only across oversight endpoints.
//   - nobody has a permission to read another user's tasks (enforced via tasks:own + owner scoping).
var rolePermissions = map[Role]map[Permission]struct{}{
	RoleMember: {
		PermAccountSelf:     {},
		PermTasksOwn:        {},
		PermRolesRequest:    {},
		PermIncidentsReport: {},
		PermTrainingSelf:    {},
	},
	RoleAdmin: {
		PermAccountSelf:     {},
		PermTasksOwn:        {},
		PermUsersRead:       {},
		PermUsersContain:    {},
		PermRolesRequest:    {},
		PermRolesApprove:    {},
		PermAlertsEscalated: {},
		PermIncidentsReport: {},
		PermReviewsRead:     {},
		PermOverviewRead:    {},
		PermSettingsRead:    {},
		PermSettingsRequest: {},
		PermTrainingSelf:    {},
		PermTrainingReport:  {},
	},
	RoleSecurityOfficer: {
		PermAccountSelf:     {},
		PermTasksOwn:        {},
		PermUsersRead:       {},
		PermUsersContain:    {},
		PermRolesRequest:    {},
		PermRolesApprove:    {},
		PermAuditRead:       {},
		PermAuditVerify:     {},
		PermAuditExport:     {},
		PermAlertsRead:      {},
		PermAlertsAck:       {},
		PermAlertsEscalated: {},
		PermIncidentsReport: {},
		PermIncidentsRead:   {},
		PermIncidentsManage: {},
		PermReviewsRead:     {},
		PermReviewsDecide:   {},
		PermOverviewRead:    {},
		PermSettingsRead:    {},
		PermSettingsApprove: {},
		PermTrainingSelf:    {},
		PermTrainingReport:  {},
	},
	RoleAuditor: {
		PermAccountSelf:     {},
		PermTasksOwn:        {},
		PermUsersRead:       {},
		PermRolesRequest:    {},
		PermAuditRead:       {},
		PermAuditVerify:     {},
		PermAuditExport:     {},
		PermAlertsRead:      {},
		PermIncidentsReport: {},
		PermIncidentsRead:   {},
		PermReviewsRead:     {},
		PermOverviewRead:    {},
		PermSettingsRead:    {},
		PermTrainingSelf:    {},
		PermTrainingReport:  {},
	},
}

// RoleHasPermission reports whether a single role grants permission p.
// Unknown roles and unknown permissions always return false (deny by default).
func RoleHasPermission(role Role, p Permission) bool {
	if p == PermPublic {
		return true
	}
	perms, ok := rolePermissions[role]
	if !ok {
		return false
	}
	_, allowed := perms[p]
	return allowed
}

// RolesHaveAnyPermission reports whether at least one role in roles grants at least
// one permission in required. Empty required lists or unknown permissions always deny.
func RolesHaveAnyPermission(roles []Role, required ...Permission) bool {
	if len(required) == 0 {
		return false
	}
	for _, req := range required {
		if !IsValidPermission(req) {
			return false
		}
	}
	for _, req := range required {
		if req == PermPublic {
			return true
		}
		for _, r := range roles {
			if RoleHasPermission(r, req) {
				return true
			}
		}
	}
	return false
}

// isAuditReadPermission reports whether p grants access to audit log data,
// which must itself be audited (SPEC.md 2.3.3).
func isAuditReadPermission(p Permission) bool {
	return p == PermAuditRead || p == PermAuditVerify || p == PermAuditExport
}
