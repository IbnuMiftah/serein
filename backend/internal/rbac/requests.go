package rbac

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"serein/backend/internal/audit"
)

const (
	// DefaultRequestTTL is the 72-hour auto-expiry window for role change requests (SPEC.md Appendix B).
	DefaultRequestTTL = 72 * time.Hour

	minRequestReasonLen = 10
	maxRequestReasonLen = 500
	maxCommentLen       = 500
)

// RequestAction is either "grant" or "revoke".
type RequestAction string

const (
	ActionGrant  RequestAction = "grant"
	ActionRevoke RequestAction = "revoke"
)

// RequestStatus matches the rcr_status_valid CHECK constraint in 000003_rbac.up.sql.
type RequestStatus string

const (
	StatusPending   RequestStatus = "pending"
	StatusApproved  RequestStatus = "approved"
	StatusRejected  RequestStatus = "rejected"
	StatusExpired   RequestStatus = "expired"
	StatusCancelled RequestStatus = "cancelled"
	StatusApplied   RequestStatus = "applied"
)

var (
	// ErrInvalidInput is returned for invalid role, action, reason, or comment parameters.
	ErrInvalidInput = errors.New("rbac: invalid input")
	// ErrNotFound is returned when a role change request does not exist.
	ErrNotFound = errors.New("rbac: role request not found")
	// ErrConflict is returned when a request is already closed or conflicts with current assignments.
	ErrConflict = errors.New("rbac: role request conflict")
	// ErrSeparationOfDuties is returned when a decider attempts to approve or reject their own request
	// or a request targeting themselves (SPEC.md 1.1.4 / Demo Story 3).
	ErrSeparationOfDuties = errors.New("rbac: separation of duties violation")
	// ErrRequestExpired is returned when approving or rejecting a request past its 72h expiry.
	ErrRequestExpired = errors.New("rbac: role request expired")
)

// Clock provides injectable time so tests advance time deterministically without sleeping.
type Clock interface {
	Now() time.Time
}

// SystemClock returns real wall-clock time.
type SystemClock struct{}

func (SystemClock) Now() time.Time { return time.Now() }

// SessionRevoker revokes all active sessions for a user whose privileges changed (SPEC.md 1.1.6 / 1.4.6).
// Kept as a narrow interface to avoid an import cycle with internal/auth.
type SessionRevoker interface {
	RevokeUserSessionsForRoleChange(ctx context.Context, userID string) (int, error)
}

type txBeginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// RoleRequest is a persisted role_change_requests record.
type RoleRequest struct {
	ID              string
	RequesterID     string
	TargetID        string
	Role            Role
	Action          RequestAction
	Reason          string
	Status          RequestStatus
	CreatedAt       time.Time
	ExpiresAt       time.Time
	DecidedBy       string
	DecidedAt       *time.Time
	DecisionComment string
	CancelledAt     *time.Time
	AppliedAt       *time.Time
}

// CreateRequestInput carries parameters for opening a privileged role change request.
type CreateRequestInput struct {
	Requester Subject
	TargetID  string
	Role      Role
	Action    RequestAction
	Reason    string
}

// RoleRequestService manages the role_change_requests state machine and enforces
// Separation of Duties alongside PostgreSQL's rcr_guard and ra_guard triggers.
type RoleRequestService struct {
	db      DB
	authz   *Authorizer
	aud     *audit.Logger
	revoker SessionRevoker
	clock   Clock
	ttl     time.Duration
	log     *slog.Logger
}

// NewRoleRequestService constructs a RoleRequestService with injected dependencies.
func NewRoleRequestService(
	db DB,
	authz *Authorizer,
	aud *audit.Logger,
	revoker SessionRevoker,
	clock Clock,
	log *slog.Logger,
) *RoleRequestService {
	if clock == nil {
		clock = SystemClock{}
	}
	if log == nil {
		log = slog.Default()
	}
	return &RoleRequestService{
		db:      db,
		authz:   authz,
		aud:     aud,
		revoker: revoker,
		clock:   clock,
		ttl:     DefaultRequestTTL,
		log:     log,
	}
}

func isPrivilegedRole(r Role) bool {
	return r == RoleAdmin || r == RoleSecurityOfficer || r == RoleAuditor
}

// CreateRequest opens a pending privileged role grant or revoke request.
// Any authenticated user may request a change for themselves; only an admin may request
// a change on behalf of another user (SPEC.md Appendix B).
func (s *RoleRequestService) CreateRequest(ctx context.Context, in CreateRequestInput) (RoleRequest, error) {
	if in.Requester.UserID == "" {
		return RoleRequest{}, ErrUnauthenticated
	}
	targetID := in.TargetID
	if targetID == "" {
		targetID = in.Requester.UserID
	}
	if !isPrivilegedRole(in.Role) {
		return RoleRequest{}, ErrInvalidInput
	}
	if in.Action != ActionGrant && in.Action != ActionRevoke {
		return RoleRequest{}, ErrInvalidInput
	}
	reason := strings.TrimSpace(in.Reason)
	reasonLen := utf8.RuneCountInString(reason)
	if reasonLen < minRequestReasonLen || reasonLen > maxRequestReasonLen {
		return RoleRequest{}, ErrInvalidInput
	}

	reqRoles, err := s.authz.LoadActiveRoles(ctx, in.Requester.UserID)
	if err != nil {
		return RoleRequest{}, err
	}
	if !RolesHaveAnyPermission(reqRoles, PermRolesRequest) {
		s.auditBestEffort(ctx, audit.Event{
			ActorID:       in.Requester.UserID,
			ActorName:     actorNameOrUnknown(in.Requester.DisplayName),
			IP:            in.Requester.IP,
			UserAgent:     in.Requester.UserAgent,
			Action:        "authz.denied",
			Resource:      "role_requests",
			Outcome:       audit.OutcomeDenied,
			CorrelationID: in.Requester.CorrelationID,
			Details: map[string]any{
				"reason": "missing_roles_request",
			},
		})
		return RoleRequest{}, ErrForbidden
	}

	// Only admins may open a role change request on behalf of another user.
	if targetID != in.Requester.UserID && !slices.Contains(reqRoles, RoleAdmin) {
		s.auditBestEffort(ctx, audit.Event{
			ActorID:       in.Requester.UserID,
			ActorName:     actorNameOrUnknown(in.Requester.DisplayName),
			IP:            in.Requester.IP,
			UserAgent:     in.Requester.UserAgent,
			Action:        "authz.denied",
			Resource:      "role_requests",
			Outcome:       audit.OutcomeDenied,
			CorrelationID: in.Requester.CorrelationID,
			Details: map[string]any{
				"reason":    "only_admin_may_request_for_others",
				"target_id": targetID,
			},
		})
		return RoleRequest{}, ErrForbidden
	}

	now := s.clock.Now().UTC()
	expiresAt := now.Add(s.ttl)

	var req RoleRequest
	err = s.db.QueryRow(ctx, `
		INSERT INTO role_change_requests (requester_id, target_id, role, action, reason, status, created_at, expires_at)
		VALUES ($1, $2, $3, $4, $5, 'pending', $6::timestamptz, $7::timestamptz)
		RETURNING id::text, requester_id::text, target_id::text, role, action, reason, status, created_at, expires_at`,
		in.Requester.UserID,
		targetID,
		string(in.Role),
		string(in.Action),
		reason,
		now,
		expiresAt,
	).Scan(
		&req.ID,
		&req.RequesterID,
		&req.TargetID,
		&req.Role,
		&req.Action,
		&req.Reason,
		&req.Status,
		&req.CreatedAt,
		&req.ExpiresAt,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23503" {
			return RoleRequest{}, ErrNotFound
		}
		return RoleRequest{}, fmt.Errorf("rbac: creating role request: %w", err)
	}

	s.auditBestEffort(ctx, audit.Event{
		ActorID:       in.Requester.UserID,
		ActorName:     actorNameOrUnknown(in.Requester.DisplayName),
		IP:            in.Requester.IP,
		UserAgent:     in.Requester.UserAgent,
		Action:        "role.request.create",
		Resource:      "role_request:" + req.ID,
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: in.Requester.CorrelationID,
		Details: map[string]any{
			"request_id": req.ID,
			"target_id":  req.TargetID,
			"role":       string(req.Role),
			"action":     string(req.Action),
		},
	})

	return req, nil
}

// Approve validates Separation of Duties and approver eligibility, approves and applies the
// role assignment atomically in one transaction, revokes the target's active sessions, and audits.
func (s *RoleRequestService) Approve(ctx context.Context, decider Subject, requestID, comment string) (RoleRequest, error) {
	if decider.UserID == "" {
		return RoleRequest{}, ErrUnauthenticated
	}
	comment = strings.TrimSpace(comment)
	if utf8.RuneCountInString(comment) > maxCommentLen {
		return RoleRequest{}, ErrInvalidInput
	}

	tb, ok := s.db.(txBeginner)
	if !ok {
		return RoleRequest{}, errors.New("rbac: database does not support transactions")
	}
	tx, err := tb.Begin(ctx)
	if err != nil {
		return RoleRequest{}, fmt.Errorf("rbac: starting approve transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	req, err := lockRoleRequest(ctx, tx, requestID)
	if err != nil {
		return RoleRequest{}, err
	}
	if req.Status != StatusPending {
		return RoleRequest{}, ErrConflict
	}

	now := s.clock.Now().UTC()
	if !now.Before(req.ExpiresAt) {
		if _, expErr := tx.Exec(ctx, `UPDATE role_change_requests SET status = 'expired' WHERE id = $1`, req.ID); expErr != nil {
			return RoleRequest{}, fmt.Errorf("rbac: marking expired request: %w", expErr)
		}
		if commitErr := tx.Commit(ctx); commitErr != nil {
			return RoleRequest{}, fmt.Errorf("rbac: committing expired request: %w", commitErr)
		}
		return RoleRequest{}, ErrRequestExpired
	}

	if err := s.enforceDeciderEligibility(ctx, tx, decider, req); err != nil {
		return RoleRequest{}, err
	}

	var commentArg any
	if comment != "" {
		commentArg = comment
	}

	// Step 1: transition pending -> approved (enforced by rcr_guard and rcr_separation_of_duties).
	if _, err := tx.Exec(ctx, `
		UPDATE role_change_requests
		   SET status = 'approved',
		       decided_by = $2,
		       decided_at = $3::timestamptz,
		       decision_comment = $4
		 WHERE id = $1`,
		req.ID,
		decider.UserID,
		now,
		commentArg,
	); err != nil {
		return RoleRequest{}, mapDBError(err, "approving role request")
	}

	// Step 2: apply the role assignment while the request is in 'approved' state (required by ra_guard).
	if req.Action == ActionGrant {
		if _, err := tx.Exec(ctx, `
			INSERT INTO role_assignments (user_id, role, granted_at, granted_by, request_id)
			VALUES ($1, $2, $3::timestamptz, $4, $5)`,
			req.TargetID,
			string(req.Role),
			now,
			decider.UserID,
			req.ID,
		); err != nil {
			return RoleRequest{}, mapDBError(err, "granting role assignment")
		}
	} else {
		tag, err := tx.Exec(ctx, `
			UPDATE role_assignments
			   SET revoked_at = $1::timestamptz,
			       revoke_request_id = $2
			 WHERE user_id = $3
			   AND role = $4
			   AND revoked_at IS NULL`,
			now,
			req.ID,
			req.TargetID,
			string(req.Role),
		)
		if err != nil {
			return RoleRequest{}, mapDBError(err, "revoking role assignment")
		}
		if tag.RowsAffected() == 0 {
			return RoleRequest{}, ErrConflict
		}
	}

	// Step 3: transition approved -> applied.
	if _, err := tx.Exec(ctx, `
		UPDATE role_change_requests
		   SET status = 'applied',
		       applied_at = $2::timestamptz
		 WHERE id = $1`,
		req.ID,
		now,
	); err != nil {
		return RoleRequest{}, mapDBError(err, "marking role request applied")
	}

	if err := tx.Commit(ctx); err != nil {
		return RoleRequest{}, fmt.Errorf("rbac: committing role approval: %w", err)
	}

	// Reset target's active sessions/token families so privilege changes take effect immediately.
	revokedSessions := 0
	if s.revoker != nil {
		n, revErr := s.revoker.RevokeUserSessionsForRoleChange(ctx, req.TargetID)
		if revErr != nil {
			s.log.ErrorContext(ctx, "failed to revoke sessions after role change", "target_id", req.TargetID, "error", revErr.Error())
		} else {
			revokedSessions = n
		}
	}

	s.auditBestEffort(ctx, audit.Event{
		ActorID:       decider.UserID,
		ActorName:     actorNameOrUnknown(decider.DisplayName),
		IP:            decider.IP,
		UserAgent:     decider.UserAgent,
		Action:        "role.request.approve",
		Resource:      "role_request:" + req.ID,
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: decider.CorrelationID,
		Details: map[string]any{
			"request_id":       req.ID,
			"target_id":        req.TargetID,
			"role":             string(req.Role),
			"action":           string(req.Action),
			"sessions_revoked": revokedSessions,
		},
	})

	req.Status = StatusApplied
	req.DecidedBy = decider.UserID
	req.DecidedAt = &now
	req.DecisionComment = comment
	req.AppliedAt = &now
	return req, nil
}

// Reject validates Separation of Duties and approver eligibility and closes the request as rejected.
func (s *RoleRequestService) Reject(ctx context.Context, decider Subject, requestID, comment string) (RoleRequest, error) {
	if decider.UserID == "" {
		return RoleRequest{}, ErrUnauthenticated
	}
	comment = strings.TrimSpace(comment)
	if utf8.RuneCountInString(comment) > maxCommentLen {
		return RoleRequest{}, ErrInvalidInput
	}

	tb, ok := s.db.(txBeginner)
	if !ok {
		return RoleRequest{}, errors.New("rbac: database does not support transactions")
	}
	tx, err := tb.Begin(ctx)
	if err != nil {
		return RoleRequest{}, fmt.Errorf("rbac: starting reject transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	req, err := lockRoleRequest(ctx, tx, requestID)
	if err != nil {
		return RoleRequest{}, err
	}
	if req.Status != StatusPending {
		return RoleRequest{}, ErrConflict
	}

	now := s.clock.Now().UTC()
	if !now.Before(req.ExpiresAt) {
		if _, expErr := tx.Exec(ctx, `UPDATE role_change_requests SET status = 'expired' WHERE id = $1`, req.ID); expErr != nil {
			return RoleRequest{}, fmt.Errorf("rbac: marking expired request: %w", expErr)
		}
		if commitErr := tx.Commit(ctx); commitErr != nil {
			return RoleRequest{}, fmt.Errorf("rbac: committing expired request: %w", commitErr)
		}
		return RoleRequest{}, ErrRequestExpired
	}

	if err := s.enforceDeciderEligibility(ctx, tx, decider, req); err != nil {
		return RoleRequest{}, err
	}

	var commentArg any
	if comment != "" {
		commentArg = comment
	}

	if _, err := tx.Exec(ctx, `
		UPDATE role_change_requests
		   SET status = 'rejected',
		       decided_by = $2,
		       decided_at = $3::timestamptz,
		       decision_comment = $4
		 WHERE id = $1`,
		req.ID,
		decider.UserID,
		now,
		commentArg,
	); err != nil {
		return RoleRequest{}, mapDBError(err, "rejecting role request")
	}

	if err := tx.Commit(ctx); err != nil {
		return RoleRequest{}, fmt.Errorf("rbac: committing role rejection: %w", err)
	}

	s.auditBestEffort(ctx, audit.Event{
		ActorID:       decider.UserID,
		ActorName:     actorNameOrUnknown(decider.DisplayName),
		IP:            decider.IP,
		UserAgent:     decider.UserAgent,
		Action:        "role.request.reject",
		Resource:      "role_request:" + req.ID,
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: decider.CorrelationID,
		Details: map[string]any{
			"request_id": req.ID,
			"target_id":  req.TargetID,
			"role":       string(req.Role),
			"action":     string(req.Action),
		},
	})

	req.Status = StatusRejected
	req.DecidedBy = decider.UserID
	req.DecidedAt = &now
	req.DecisionComment = comment
	return req, nil
}

// Cancel lets the original requester withdraw their own pending request.
func (s *RoleRequestService) Cancel(ctx context.Context, actor Subject, requestID string) (RoleRequest, error) {
	if actor.UserID == "" {
		return RoleRequest{}, ErrUnauthenticated
	}

	tb, ok := s.db.(txBeginner)
	if !ok {
		return RoleRequest{}, errors.New("rbac: database does not support transactions")
	}
	tx, err := tb.Begin(ctx)
	if err != nil {
		return RoleRequest{}, fmt.Errorf("rbac: starting cancel transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	req, err := lockRoleRequest(ctx, tx, requestID)
	if err != nil {
		return RoleRequest{}, err
	}
	if req.RequesterID != actor.UserID {
		return RoleRequest{}, ErrForbidden
	}
	if req.Status != StatusPending {
		return RoleRequest{}, ErrConflict
	}

	now := s.clock.Now().UTC()
	if _, err := tx.Exec(ctx, `
		UPDATE role_change_requests
		   SET status = 'cancelled',
		       cancelled_at = $2::timestamptz
		 WHERE id = $1`,
		req.ID,
		now,
	); err != nil {
		return RoleRequest{}, mapDBError(err, "cancelling role request")
	}

	if err := tx.Commit(ctx); err != nil {
		return RoleRequest{}, fmt.Errorf("rbac: committing role cancellation: %w", err)
	}

	s.auditBestEffort(ctx, audit.Event{
		ActorID:       actor.UserID,
		ActorName:     actorNameOrUnknown(actor.DisplayName),
		IP:            actor.IP,
		UserAgent:     actor.UserAgent,
		Action:        "role.request.cancel",
		Resource:      "role_request:" + req.ID,
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: actor.CorrelationID,
		Details: map[string]any{
			"request_id": req.ID,
			"target_id":  req.TargetID,
			"role":       string(req.Role),
			"action":     string(req.Action),
		},
	})

	req.Status = StatusCancelled
	req.CancelledAt = &now
	return req, nil
}

// ExpirePending marks all pending requests whose expires_at <= now as expired.
func (s *RoleRequestService) ExpirePending(ctx context.Context) (int, error) {
	now := s.clock.Now().UTC()
	tag, err := s.db.Exec(ctx, `
		UPDATE role_change_requests
		   SET status = 'expired'
		 WHERE status = 'pending'
		   AND expires_at <= $1::timestamptz`,
		now,
	)
	if err != nil {
		return 0, fmt.Errorf("rbac: expiring pending role requests: %w", err)
	}
	return int(tag.RowsAffected()), nil
}

// enforceDeciderEligibility checks both Separation of Duties (decider not in {requester, target})
// and the SPEC.md Appendix B approver rule: security_officer approves unless requester or target
// holds security_officer, in which case an admin approves instead.
func (s *RoleRequestService) enforceDeciderEligibility(ctx context.Context, db DB, decider Subject, req RoleRequest) error {
	if decider.UserID == req.RequesterID || decider.UserID == req.TargetID {
		s.auditBestEffort(ctx, audit.Event{
			ActorID:       decider.UserID,
			ActorName:     actorNameOrUnknown(decider.DisplayName),
			IP:            decider.IP,
			UserAgent:     decider.UserAgent,
			Action:        "role.request.sod_violation",
			Resource:      "role_request:" + req.ID,
			Outcome:       audit.OutcomeDenied,
			CorrelationID: decider.CorrelationID,
			Details: map[string]any{
				"request_id": req.ID,
				"target_id":  req.TargetID,
				"role":       string(req.Role),
				"reason":     "self_or_target_decision_blocked",
			},
		})
		return ErrSeparationOfDuties
	}

	reqRoles, err := loadRolesTx(ctx, db, req.RequesterID)
	if err != nil {
		return err
	}
	targetRoles, err := loadRolesTx(ctx, db, req.TargetID)
	if err != nil {
		return err
	}
	deciderRoles, err := loadRolesTx(ctx, db, decider.UserID)
	if err != nil {
		return err
	}

	needed := RoleSecurityOfficer
	if slices.Contains(reqRoles, RoleSecurityOfficer) || slices.Contains(targetRoles, RoleSecurityOfficer) {
		needed = RoleAdmin
	}

	if !slices.Contains(deciderRoles, needed) {
		s.auditBestEffort(ctx, audit.Event{
			ActorID:       decider.UserID,
			ActorName:     actorNameOrUnknown(decider.DisplayName),
			IP:            decider.IP,
			UserAgent:     decider.UserAgent,
			Action:        "authz.denied",
			Resource:      "role_request:" + req.ID,
			Outcome:       audit.OutcomeDenied,
			CorrelationID: decider.CorrelationID,
			Details: map[string]any{
				"request_id":    req.ID,
				"required_role": string(needed),
				"decider_roles": rolesToStrings(deciderRoles),
			},
		})
		return ErrForbidden
	}

	return nil
}

func lockRoleRequest(ctx context.Context, db DB, requestID string) (RoleRequest, error) {
	var (
		req       RoleRequest
		decidedBy *string
		comment   *string
	)
	err := db.QueryRow(ctx, `
		SELECT id::text, requester_id::text, target_id::text, role, action, reason, status,
		       created_at, expires_at, decided_by::text, decided_at, decision_comment, cancelled_at, applied_at
		  FROM role_change_requests
		 WHERE id = $1
		 FOR UPDATE`,
		requestID,
	).Scan(
		&req.ID,
		&req.RequesterID,
		&req.TargetID,
		&req.Role,
		&req.Action,
		&req.Reason,
		&req.Status,
		&req.CreatedAt,
		&req.ExpiresAt,
		&decidedBy,
		&req.DecidedAt,
		&comment,
		&req.CancelledAt,
		&req.AppliedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return RoleRequest{}, ErrNotFound
		}
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "22P02" {
			return RoleRequest{}, ErrNotFound
		}
		return RoleRequest{}, fmt.Errorf("rbac: loading role request: %w", err)
	}
	if decidedBy != nil {
		req.DecidedBy = *decidedBy
	}
	if comment != nil {
		req.DecisionComment = *comment
	}
	return req, nil
}

func loadRolesTx(ctx context.Context, db DB, userID string) ([]Role, error) {
	rows, err := db.Query(ctx, `
		SELECT ra.role
		  FROM role_assignments ra
		  JOIN users u ON u.id = ra.user_id
		 WHERE ra.user_id = $1
		   AND ra.revoked_at IS NULL
		   AND u.status = 'active'
		   AND u.deleted_at IS NULL`,
		userID,
	)
	if err != nil {
		return nil, fmt.Errorf("rbac: loading roles in tx: %w", err)
	}
	defer rows.Close()

	var roles []Role
	for rows.Next() {
		var r string
		if err := rows.Scan(&r); err != nil {
			return nil, fmt.Errorf("rbac: scanning role in tx: %w", err)
		}
		roles = append(roles, Role(r))
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rbac: iterating roles in tx: %w", err)
	}
	return roles, nil
}

func mapDBError(err error, op string) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505":
			return ErrConflict
		case "42501":
			return ErrForbidden
		case "23514":
			if strings.Contains(pgErr.ConstraintName, "separation_of_duties") {
				return ErrSeparationOfDuties
			}
			return ErrConflict
		}
	}
	return fmt.Errorf("rbac: %s: %w", op, err)
}

func (s *RoleRequestService) auditBestEffort(ctx context.Context, ev audit.Event) {
	if s.aud == nil {
		return
	}
	if _, err := s.aud.Record(ctx, ev); err != nil {
		s.log.ErrorContext(ctx, "failed to record role request audit event", "action", ev.Action, "error", err.Error())
	}
}
