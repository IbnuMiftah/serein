package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"serein/backend/internal/auth"
	"serein/backend/internal/httpx"
	"serein/backend/internal/rbac"
)

const (
	defaultRolePageLimit = 25
	maxRolePageLimit     = 100
)

var uuidRegex = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func isUUIDString(s string) bool {
	return uuidRegex.MatchString(s)
}

type sessionRevokerAdapter struct {
	sessions *auth.SessionService
}

func (a sessionRevokerAdapter) RevokeUserSessionsForRoleChange(ctx context.Context, userID string) (int, error) {
	if a.sessions == nil {
		return 0, fmt.Errorf("session service unavailable")
	}
	return a.sessions.RevokeAll(ctx, userID, auth.RevokeReasonRoleChange)
}

type createRoleRequestPayload struct {
	TargetUserID string `json:"target_user_id"`
	Role         string `json:"role"`
	Action       string `json:"action"`
	Reason       string `json:"reason"`
}

type decisionPayload struct {
	Comment string `json:"comment"`
}

type roleRequestResponse struct {
	ID              string               `json:"id"`
	Requester       userSummaryResponse  `json:"requester"`
	Target          userSummaryResponse  `json:"target"`
	Role            string               `json:"role"`
	Action          string               `json:"action"`
	Reason          string               `json:"reason"`
	Status          string               `json:"status"`
	CreatedAt       time.Time            `json:"created_at"`
	ExpiresAt       time.Time            `json:"expires_at"`
	DecidedBy       *userSummaryResponse `json:"decided_by"`
	DecisionComment *string              `json:"decision_comment"`
	CanDecide       bool                 `json:"can_decide"`
	BlockedReason   *string              `json:"blocked_reason"`
}

type roleRequestPageResponse struct {
	Items      []roleRequestResponse `json:"items"`
	NextCursor *string               `json:"next_cursor"`
}

func (a *App) handleCreateRoleRequest(w http.ResponseWriter, r *http.Request) {
	sub, ok := rbac.SubjectFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	var req createRoleRequestPayload
	if err := httpx.DecodeJSON(w, r, &req); err != nil {
		return
	}
	if req.TargetUserID != "" && !isUUIDString(req.TargetUserID) {
		httpx.WriteError(w, r, httpx.CodeInvalidInput)
		return
	}
	if a.RoleRequests == nil || a.Pool == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	rr, err := a.RoleRequests.CreateRequest(r.Context(), rbac.CreateRequestInput{
		Requester: sub,
		TargetID:  req.TargetUserID,
		Role:      rbac.Role(req.Role),
		Action:    rbac.RequestAction(req.Action),
		Reason:    req.Reason,
	})
	if err != nil {
		a.writeRoleError(w, r, err)
		return
	}

	resp, err := a.buildRoleRequestResponse(r.Context(), sub, rr)
	if err != nil {
		a.writeRoleError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, resp)
}

func (a *App) handleListMyRoleRequests(w http.ResponseWriter, r *http.Request) {
	sub, ok := rbac.SubjectFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	if a.RoleRequests == nil || a.Pool == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}
	limit, cursorTime, cursorID, err := parseRolePageParams(r)
	if err != nil {
		httpx.WriteError(w, r, httpx.CodeInvalidInput)
		return
	}

	_, _ = a.RoleRequests.ExpirePending(r.Context())

	var rows pgx.Rows
	if cursorTime != nil {
		rows, err = a.Pool.Query(r.Context(), `
			SELECT id::text, requester_id::text, target_id::text, role, action, reason, status,
			       created_at, expires_at, decided_by::text, decided_at, decision_comment, cancelled_at, applied_at
			  FROM role_change_requests
			 WHERE (requester_id = $1::uuid OR target_id = $1::uuid)
			   AND (created_at < $2::timestamptz OR (created_at = $2::timestamptz AND id < $3::uuid))
			 ORDER BY created_at DESC, id DESC
			 LIMIT $4`,
			sub.UserID, *cursorTime, cursorID, limit+1,
		)
	} else {
		rows, err = a.Pool.Query(r.Context(), `
			SELECT id::text, requester_id::text, target_id::text, role, action, reason, status,
			       created_at, expires_at, decided_by::text, decided_at, decision_comment, cancelled_at, applied_at
			  FROM role_change_requests
			 WHERE requester_id = $1::uuid OR target_id = $1::uuid
			 ORDER BY created_at DESC, id DESC
			 LIMIT $2`,
			sub.UserID, limit+1,
		)
	}
	if err != nil {
		a.writeRoleError(w, r, fmt.Errorf("list my role requests: %w", err))
		return
	}
	defer rows.Close()

	a.writeRoleRequestPage(w, r, sub, rows, limit)
}

func (a *App) handleListPendingRoleRequests(w http.ResponseWriter, r *http.Request) {
	sub, ok := rbac.SubjectFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	if a.RoleRequests == nil || a.Pool == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}
	limit, cursorTime, cursorID, err := parseRolePageParams(r)
	if err != nil {
		httpx.WriteError(w, r, httpx.CodeInvalidInput)
		return
	}

	_, _ = a.RoleRequests.ExpirePending(r.Context())

	now := time.Now().UTC()
	var rows pgx.Rows
	if cursorTime != nil {
		rows, err = a.Pool.Query(r.Context(), `
			SELECT id::text, requester_id::text, target_id::text, role, action, reason, status,
			       created_at, expires_at, decided_by::text, decided_at, decision_comment, cancelled_at, applied_at
			  FROM role_change_requests
			 WHERE status = 'pending'
			   AND expires_at > $1::timestamptz
			   AND (created_at < $2::timestamptz OR (created_at = $2::timestamptz AND id < $3::uuid))
			 ORDER BY created_at DESC, id DESC
			 LIMIT $4`,
			now, *cursorTime, cursorID, limit+1,
		)
	} else {
		rows, err = a.Pool.Query(r.Context(), `
			SELECT id::text, requester_id::text, target_id::text, role, action, reason, status,
			       created_at, expires_at, decided_by::text, decided_at, decision_comment, cancelled_at, applied_at
			  FROM role_change_requests
			 WHERE status = 'pending'
			   AND expires_at > $1::timestamptz
			 ORDER BY created_at DESC, id DESC
			 LIMIT $2`,
			now, limit+1,
		)
	}
	if err != nil {
		a.writeRoleError(w, r, fmt.Errorf("list pending role requests: %w", err))
		return
	}
	defer rows.Close()

	a.writeRoleRequestPage(w, r, sub, rows, limit)
}

func (a *App) handleGetRoleRequest(w http.ResponseWriter, r *http.Request) {
	sub, ok := rbac.SubjectFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	id := r.PathValue("id")
	if !isUUIDString(id) {
		httpx.WriteError(w, r, httpx.CodeNotFound)
		return
	}
	if a.RoleRequests == nil || a.Pool == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	_, _ = a.RoleRequests.ExpirePending(r.Context())

	rr, err := scanRoleRequestRow(a.Pool.QueryRow(r.Context(), `
		SELECT id::text, requester_id::text, target_id::text, role, action, reason, status,
		       created_at, expires_at, decided_by::text, decided_at, decision_comment, cancelled_at, applied_at
		  FROM role_change_requests
		 WHERE id = $1::uuid`,
		id,
	))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			httpx.WriteError(w, r, httpx.CodeNotFound)
			return
		}
		a.writeRoleError(w, r, fmt.Errorf("get role request: %w", err))
		return
	}

	if sub.UserID != rr.RequesterID && sub.UserID != rr.TargetID && !rbac.RolesHaveAnyPermission(sub.Roles, rbac.PermRolesApprove) {
		httpx.WriteError(w, r, httpx.CodeNotFound)
		return
	}

	resp, err := a.buildRoleRequestResponse(r.Context(), sub, rr)
	if err != nil {
		a.writeRoleError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, resp)
}

func (a *App) handleApproveRoleRequest(w http.ResponseWriter, r *http.Request) {
	a.handleRoleDecision(w, r, true)
}

func (a *App) handleRejectRoleRequest(w http.ResponseWriter, r *http.Request) {
	a.handleRoleDecision(w, r, false)
}

func (a *App) handleRoleDecision(w http.ResponseWriter, r *http.Request, approve bool) {
	sub, ok := rbac.SubjectFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	id := r.PathValue("id")
	if !isUUIDString(id) {
		httpx.WriteError(w, r, httpx.CodeInvalidInput)
		return
	}
	var req decisionPayload
	if err := httpx.DecodeJSON(w, r, &req); err != nil {
		return
	}
	if a.RoleRequests == nil || a.Pool == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	var (
		rr  rbac.RoleRequest
		err error
	)
	if approve {
		rr, err = a.RoleRequests.Approve(r.Context(), sub, id, req.Comment)
	} else {
		rr, err = a.RoleRequests.Reject(r.Context(), sub, id, req.Comment)
	}
	if err != nil {
		a.writeRoleError(w, r, err)
		return
	}

	resp, err := a.buildRoleRequestResponse(r.Context(), sub, rr)
	if err != nil {
		a.writeRoleError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, resp)
}

func (a *App) handleCancelRoleRequest(w http.ResponseWriter, r *http.Request) {
	sub, ok := rbac.SubjectFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	id := r.PathValue("id")
	if !isUUIDString(id) {
		httpx.WriteError(w, r, httpx.CodeInvalidInput)
		return
	}
	if a.RoleRequests == nil || a.Pool == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	rr, err := a.RoleRequests.Cancel(r.Context(), sub, id)
	if err != nil {
		a.writeRoleError(w, r, err)
		return
	}

	resp, err := a.buildRoleRequestResponse(r.Context(), sub, rr)
	if err != nil {
		a.writeRoleError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, resp)
}

func (a *App) writeRoleRequestPage(w http.ResponseWriter, r *http.Request, sub rbac.Subject, rows pgx.Rows, limit int) {
	var raw []rbac.RoleRequest
	for rows.Next() {
		rr, err := scanRoleRequestRow(rows)
		if err != nil {
			a.writeRoleError(w, r, fmt.Errorf("scan role request: %w", err))
			return
		}
		raw = append(raw, rr)
	}
	if err := rows.Err(); err != nil {
		a.writeRoleError(w, r, fmt.Errorf("iterate role requests: %w", err))
		return
	}

	var nextCursor *string
	if len(raw) > limit {
		raw = raw[:limit]
		last := raw[len(raw)-1]
		encoded := encodeRoleCursor(last.CreatedAt, last.ID)
		nextCursor = &encoded
	}

	items := make([]roleRequestResponse, 0, len(raw))
	for _, rr := range raw {
		resp, err := a.buildRoleRequestResponse(r.Context(), sub, rr)
		if err != nil {
			a.writeRoleError(w, r, err)
			return
		}
		items = append(items, resp)
	}
	httpx.WriteJSON(w, http.StatusOK, roleRequestPageResponse{
		Items:      items,
		NextCursor: nextCursor,
	})
}

func (a *App) buildRoleRequestResponse(ctx context.Context, viewer rbac.Subject, rr rbac.RoleRequest) (roleRequestResponse, error) {
	requester, err := a.loadUserSummary(ctx, rr.RequesterID)
	if err != nil {
		return roleRequestResponse{}, err
	}
	target := requester
	if rr.TargetID != rr.RequesterID {
		target, err = a.loadUserSummary(ctx, rr.TargetID)
		if err != nil {
			return roleRequestResponse{}, err
		}
	}
	var decidedBy *userSummaryResponse
	if rr.DecidedBy != "" {
		d, err := a.loadUserSummary(ctx, rr.DecidedBy)
		if err != nil {
			return roleRequestResponse{}, err
		}
		decidedBy = &d
	}
	var decisionComment *string
	if rr.DecisionComment != "" {
		c := rr.DecisionComment
		decisionComment = &c
	}

	canDecide, blockedReason := evaluateCanDecide(viewer, rr, requester.Roles, target.Roles)

	return roleRequestResponse{
		ID:              rr.ID,
		Requester:       requester,
		Target:          target,
		Role:            string(rr.Role),
		Action:          string(rr.Action),
		Reason:          rr.Reason,
		Status:          string(rr.Status),
		CreatedAt:       rr.CreatedAt,
		ExpiresAt:       rr.ExpiresAt,
		DecidedBy:       decidedBy,
		DecisionComment: decisionComment,
		CanDecide:       canDecide,
		BlockedReason:   blockedReason,
	}, nil
}

func evaluateCanDecide(viewer rbac.Subject, rr rbac.RoleRequest, requesterRoles, targetRoles []string) (bool, *string) {
	if rr.Status != rbac.StatusPending || !rr.ExpiresAt.After(time.Now().UTC()) {
		return false, nil
	}
	if viewer.UserID == rr.RequesterID || viewer.UserID == rr.TargetID {
		msg := "Separation of duties: you cannot decide a request you submitted or that targets you."
		return false, &msg
	}
	if !rbac.RolesHaveAnyPermission(viewer.Roles, rbac.PermRolesApprove) {
		return false, nil
	}
	needed := rbac.RoleSecurityOfficer
	if slices.Contains(requesterRoles, string(rbac.RoleSecurityOfficer)) || slices.Contains(targetRoles, string(rbac.RoleSecurityOfficer)) {
		needed = rbac.RoleAdmin
	}
	if !slices.Contains(viewer.Roles, needed) {
		msg := fmt.Sprintf("Requires the %s role to decide this request.", needed)
		return false, &msg
	}
	return true, nil
}

func scanRoleRequestRow(row interface{ Scan(dest ...any) error }) (rbac.RoleRequest, error) {
	var (
		rr        rbac.RoleRequest
		decidedBy *string
		comment   *string
	)
	err := row.Scan(
		&rr.ID,
		&rr.RequesterID,
		&rr.TargetID,
		&rr.Role,
		&rr.Action,
		&rr.Reason,
		&rr.Status,
		&rr.CreatedAt,
		&rr.ExpiresAt,
		&decidedBy,
		&rr.DecidedAt,
		&comment,
		&rr.CancelledAt,
		&rr.AppliedAt,
	)
	if err != nil {
		return rbac.RoleRequest{}, err
	}
	if decidedBy != nil {
		rr.DecidedBy = *decidedBy
	}
	if comment != nil {
		rr.DecisionComment = *comment
	}
	return rr, nil
}

func parseRolePageParams(r *http.Request) (limit int, cursorTime *time.Time, cursorID string, err error) {
	limit = defaultRolePageLimit
	if rawLimit := r.URL.Query().Get("limit"); rawLimit != "" {
		n, convErr := strconv.Atoi(rawLimit)
		if convErr != nil || n < 1 || n > maxRolePageLimit {
			return 0, nil, "", fmt.Errorf("invalid limit")
		}
		limit = n
	}
	if rawCursor := r.URL.Query().Get("cursor"); rawCursor != "" {
		decoded, decErr := base64.RawURLEncoding.DecodeString(rawCursor)
		if decErr != nil {
			return 0, nil, "", fmt.Errorf("invalid cursor encoding")
		}
		tsStr, idStr, ok := strings.Cut(string(decoded), "|")
		if !ok || !isUUIDString(idStr) {
			return 0, nil, "", fmt.Errorf("invalid cursor format")
		}
		t, parseErr := time.Parse(time.RFC3339Nano, tsStr)
		if parseErr != nil {
			return 0, nil, "", fmt.Errorf("invalid cursor timestamp")
		}
		utc := t.UTC()
		cursorTime = &utc
		cursorID = idStr
	}
	return limit, cursorTime, cursorID, nil
}

func encodeRoleCursor(createdAt time.Time, id string) string {
	raw := createdAt.UTC().Format(time.RFC3339Nano) + "|" + id
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

func (a *App) writeRoleError(w http.ResponseWriter, r *http.Request, err error) {
	var pgErr *pgconn.PgError
	switch {
	case errors.Is(err, rbac.ErrUnauthenticated):
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
	case errors.Is(err, rbac.ErrSeparationOfDuties):
		httpx.WriteError(w, r, httpx.CodeSeparationOfDuties)
	case errors.Is(err, rbac.ErrForbidden), errors.Is(err, rbac.ErrAdminIPDenied):
		httpx.WriteError(w, r, httpx.CodeForbidden)
	case errors.Is(err, rbac.ErrNotFound):
		httpx.WriteError(w, r, httpx.CodeNotFound)
	case errors.Is(err, rbac.ErrConflict), errors.Is(err, rbac.ErrRequestExpired):
		httpx.WriteError(w, r, httpx.CodeConflict)
	case errors.Is(err, rbac.ErrInvalidInput):
		httpx.WriteError(w, r, httpx.CodeInvalidInput)
	case errors.As(err, &pgErr) && pgErr.Code == "23503":
		httpx.WriteError(w, r, httpx.CodeNotFound)
	default:
		if a.Log != nil {
			a.Log.ErrorContext(r.Context(), "role handler failed",
				"correlation_id", httpx.CorrelationID(r.Context()),
				"error", err.Error(),
			)
		}
		httpx.WriteError(w, r, httpx.CodeInternal)
	}
}
