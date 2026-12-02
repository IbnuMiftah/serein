package alerts

import "fmt"

// Rule identifies a security detection rule (PLAN.md T3.2 / SPEC.md 2.5.1).
type Rule string

const (
	RuleRepeatedLoginFailures      Rule = "repeated_login_failures"
	RuleRefreshTokenReuse          Rule = "refresh_token_reuse"
	RulePrivilegeEscalationAttempt Rule = "privilege_escalation_attempt"
	RuleAuditChainBroken           Rule = "audit_chain_broken"
	RuleSecurityConfigChanged      Rule = "security_config_changed"
	RuleBulkDataAccess             Rule = "bulk_data_access"
)

// Severity matches openapi.yaml Alert.severity.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityWarning  Severity = "warning"
	SeverityCritical Severity = "critical"
)

// Status matches openapi.yaml Alert.status.
type Status string

const (
	StatusOpen         Status = "open"
	StatusAcknowledged Status = "acknowledged"
	StatusClosed       Status = "closed"
)

const (
	repeatedLoginFailureThreshold = 5
	bulkDataAccessThreshold       = 100
)

// Signal is a normalized security event fed into the alert rule engine.
// Callers must never put passwords, tokens, hashes, or raw unknown emails in Details.
type Signal struct {
	Rule    Rule
	Count   int
	ActorID string
	Subject string
	Details map[string]any
}

// Candidate is the alert produced when a Signal satisfies a detection rule.
type Candidate struct {
	Rule     Rule
	Severity Severity
	Title    string
	Details  map[string]any
}

// EvaluateSignal checks whether sig triggers an alert rule.
func EvaluateSignal(sig Signal) (Candidate, bool) {
	details := cloneSafeDetails(sig.Details)
	if sig.ActorID != "" {
		details["actor_id"] = sig.ActorID
	}
	if sig.Subject != "" {
		details["subject"] = sig.Subject
	}

	switch sig.Rule {
	case RuleRepeatedLoginFailures:
		if sig.Count < repeatedLoginFailureThreshold {
			return Candidate{}, false
		}
		details["failure_count"] = sig.Count
		return Candidate{
			Rule:     RuleRepeatedLoginFailures,
			Severity: SeverityWarning,
			Title:    fmt.Sprintf("Repeated failed login attempts (%d)", sig.Count),
			Details:  details,
		}, true

	case RuleRefreshTokenReuse:
		return Candidate{
			Rule:     RuleRefreshTokenReuse,
			Severity: SeverityCritical,
			Title:    "Refresh token reuse detected; session family revoked",
			Details:  details,
		}, true

	case RulePrivilegeEscalationAttempt:
		return Candidate{
			Rule:     RulePrivilegeEscalationAttempt,
			Severity: SeverityCritical,
			Title:    "Privilege escalation or separation-of-duties violation blocked",
			Details:  details,
		}, true

	case RuleAuditChainBroken:
		return Candidate{
			Rule:     RuleAuditChainBroken,
			Severity: SeverityCritical,
			Title:    "Audit log hash chain integrity verification failed",
			Details:  details,
		}, true

	case RuleSecurityConfigChanged:
		return Candidate{
			Rule:     RuleSecurityConfigChanged,
			Severity: SeverityWarning,
			Title:    "Security configuration changed",
			Details:  details,
		}, true

	case RuleBulkDataAccess:
		if sig.Count < bulkDataAccessThreshold {
			return Candidate{}, false
		}
		details["record_count"] = sig.Count
		return Candidate{
			Rule:     RuleBulkDataAccess,
			Severity: SeverityWarning,
			Title:    fmt.Sprintf("Unusual bulk data access (%d records)", sig.Count),
			Details:  details,
		}, true

	default:
		return Candidate{}, false
	}
}

func cloneSafeDetails(in map[string]any) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}
