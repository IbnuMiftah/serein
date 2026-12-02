package main

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"serein/backend/internal/audit"
	"serein/backend/internal/auth"
	"serein/backend/internal/crypto"
	"serein/backend/internal/httpx"
	"serein/backend/internal/rbac"
)

const (
	defaultAdminPageLimit = 25
	maxAdminPageLimit     = 100
	minContainReasonLen   = 3
	maxContainReasonLen   = 300
)

type adminUserResponse struct {
	ID          string     `json:"id"`
	Email       string     `json:"email"`
	DisplayName string     `json:"display_name"`
	Roles       []string   `json:"roles"`
	Status      string     `json:"status"`
	MFAEnabled  bool       `json:"mfa_enabled"`
	LastLoginAt *time.Time `json:"last_login_at"`
	CreatedAt   time.Time  `json:"created_at"`
}

type adminUserPageResponse struct {
	Items      []adminUserResponse `json:"items"`
	NextCursor *string             `json:"next_cursor"`
}

type containPayload struct {
	Reason string `json:"reason"`
}

func validateContainReason(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", errors.New("invalid utf8")
	}
	for _, r := range raw {
		if unicode.IsControl(r) {
			return "", errors.New("control characters not allowed")
		}
	}
	cleaned := strings.TrimSpace(raw)
	n := utf8.RuneCountInString(cleaned)
	if n < minContainReasonLen || n > maxContainReasonLen {
		return "", errors.New("reason out of bounds")
	}
	return cleaned, nil
}

func (a *App) loadAdminUser(ctx context.Context, userID string) (adminUserResponse, error) {
	var u adminUserResponse
	err := a.Pool.QueryRow(ctx, `
		SELECT u.id::text,
		       u.email,
		       u.display_name,
		       COALESCE(ARRAY(
		         SELECT ra.role
		           FROM role_assignments ra
		          WHERE ra.user_id = u.id
		            AND ra.revoked_at IS NULL
		          ORDER BY ra.role ASC
		       ), ARRAY[]::text[]),
		       u.status,
		       COALESCE((SELECT m.enabled FROM mfa_totp m WHERE m.user_id = u.id), false),
		       (SELECT MAX(s.created_at) FROM sessions s WHERE s.user_id = u.id),
		       u.created_at
		  FROM users u
		 WHERE u.id = $1::uuid
		   AND u.deleted_at IS NULL`,
		userID,
	).Scan(&u.ID, &u.Email, &u.DisplayName, &u.Roles, &u.Status, &u.MFAEnabled, &u.LastLoginAt, &u.CreatedAt)
	if err != nil {
		return adminUserResponse{}, err
	}
	if u.Roles == nil {
		u.Roles = []string{}
	}
	return u, nil
}

func parseAdminPageParams(r *http.Request) (status, likeQ string, limit int, cursorTime *time.Time, cursorID string, err error) {
	status = r.URL.Query().Get("status")
	switch status {
	case "", "pending", "active", "locked", "disabled":
	default:
		return "", "", 0, nil, "", errors.New("invalid status")
	}

	rawQ := r.URL.Query().Get("q")
	if rawQ != "" {
		if utf8.RuneCountInString(rawQ) > 80 {
			return "", "", 0, nil, "", errors.New("query too long")
		}
		for _, ch := range rawQ {
			if unicode.IsControl(ch) {
				return "", "", 0, nil, "", errors.New("control character in q")
			}
		}
		escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(strings.TrimSpace(rawQ))
		if escaped != "" {
			likeQ = "%" + escaped + "%"
		}
	}

	limit = defaultAdminPageLimit
	if rawLimit := r.URL.Query().Get("limit"); rawLimit != "" {
		n, convErr := strconv.Atoi(rawLimit)
		if convErr != nil || n < 1 || n > maxAdminPageLimit {
			return "", "", 0, nil, "", errors.New("invalid limit")
		}
		limit = n
	}

	if rawCursor := r.URL.Query().Get("cursor"); rawCursor != "" {
		dec, decErr := base64.RawURLEncoding.DecodeString(rawCursor)
		if decErr != nil {
			return "", "", 0, nil, "", errors.New("invalid cursor encoding")
		}
		tsStr, idStr, ok := strings.Cut(string(dec), "|")
		if !ok || !isUUIDString(idStr) {
			return "", "", 0, nil, "", errors.New("invalid cursor format")
		}
		t, parseErr := time.Parse(time.RFC3339Nano, tsStr)
		if parseErr != nil {
			return "", "", 0, nil, "", errors.New("invalid cursor timestamp")
		}
		utc := t.UTC()
		cursorTime = &utc
		cursorID = idStr
	}
	return status, likeQ, limit, cursorTime, cursorID, nil
}

func (a *App) handleAdminListUsers(w http.ResponseWriter, r *http.Request) {
	if _, ok := rbac.SubjectFromContext(r.Context()); !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	if a.Pool == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	status, likeQ, limit, cursorTime, cursorID, err := parseAdminPageParams(r)
	if err != nil {
		httpx.WriteError(w, r, httpx.CodeInvalidInput)
		return
	}
	if cursorID == "" {
		cursorID = "00000000-0000-0000-0000-000000000000"
	}

	rows, err := a.Pool.Query(r.Context(), `
		SELECT u.id::text,
		       u.email,
		       u.display_name,
		       COALESCE(ARRAY(
		         SELECT ra.role
		           FROM role_assignments ra
		          WHERE ra.user_id = u.id
		            AND ra.revoked_at IS NULL
		          ORDER BY ra.role ASC
		       ), ARRAY[]::text[]),
		       u.status,
		       COALESCE((SELECT m.enabled FROM mfa_totp m WHERE m.user_id = u.id), false),
		       (SELECT MAX(s.created_at) FROM sessions s WHERE s.user_id = u.id),
		       u.created_at
		  FROM users u
		 WHERE u.deleted_at IS NULL
		   AND ($1::text = '' OR u.status = $1)
		   AND ($2::text = '' OR u.email ILIKE $2 ESCAPE '\' OR u.display_name ILIKE $2 ESCAPE '\')
		   AND ($3::timestamptz IS NULL OR u.created_at < $3::timestamptz OR (u.created_at = $3::timestamptz AND u.id < $4::uuid))
		 ORDER BY u.created_at DESC, u.id DESC
		 LIMIT $5`,
		status, likeQ, cursorTime, cursorID, limit+1,
	)
	if err != nil {
		a.logInternalError(r, "admin list users failed", err)
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}
	defer rows.Close()

	items := make([]adminUserResponse, 0)
	for rows.Next() {
		var u adminUserResponse
		if err := rows.Scan(&u.ID, &u.Email, &u.DisplayName, &u.Roles, &u.Status, &u.MFAEnabled, &u.LastLoginAt, &u.CreatedAt); err != nil {
			a.logInternalError(r, "admin scan user failed", err)
			httpx.WriteError(w, r, httpx.CodeInternal)
			return
		}
		if u.Roles == nil {
			u.Roles = []string{}
		}
		items = append(items, u)
	}
	if err := rows.Err(); err != nil {
		a.logInternalError(r, "admin iterate users failed", err)
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	var nextCursor *string
	if len(items) > limit {
		items = items[:limit]
		last := items[len(items)-1]
		raw := last.CreatedAt.UTC().Format(time.RFC3339Nano) + "|" + last.ID
		enc := base64.RawURLEncoding.EncodeToString([]byte(raw))
		nextCursor = &enc
	}
	httpx.WriteJSON(w, http.StatusOK, adminUserPageResponse{
		Items:      items,
		NextCursor: nextCursor,
	})
}

func (a *App) handleAdminGetUser(w http.ResponseWriter, r *http.Request) {
	if _, ok := rbac.SubjectFromContext(r.Context()); !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	targetID := r.PathValue("id")
	if !isUUIDString(targetID) {
		httpx.WriteError(w, r, httpx.CodeNotFound)
		return
	}
	if a.Pool == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	u, err := a.loadAdminUser(r.Context(), targetID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			httpx.WriteError(w, r, httpx.CodeNotFound)
			return
		}
		a.logInternalError(r, "admin get user failed", err)
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, u)
}

func (a *App) handleAdminDisableUser(w http.ResponseWriter, r *http.Request) {
	sub, ok := rbac.SubjectFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	targetID := r.PathValue("id")
	if !isUUIDString(targetID) {
		httpx.WriteError(w, r, httpx.CodeNotFound)
		return
	}
	var req containPayload
	if err := httpx.DecodeJSON(w, r, &req); err != nil {
		return
	}
	reason, err := validateContainReason(req.Reason)
	if err != nil {
		httpx.WriteError(w, r, httpx.CodeInvalidInput)
		return
	}
	if a.Pool == nil || a.Sessions == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	var currentStatus string
	err = a.Pool.QueryRow(r.Context(), `
		SELECT status
		  FROM users
		 WHERE id = $1::uuid
		   AND deleted_at IS NULL`,
		targetID,
	).Scan(&currentStatus)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			httpx.WriteError(w, r, httpx.CodeNotFound)
			return
		}
		a.logInternalError(r, "admin disable lookup failed", err)
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}
	if currentStatus == "disabled" {
		httpx.WriteError(w, r, httpx.CodeConflict)
		return
	}

	now := time.Now().UTC()
	if _, err := a.Pool.Exec(r.Context(), `
		UPDATE users
		   SET status = 'disabled',
		       disabled_at = $2::timestamptz
		 WHERE id = $1::uuid
		   AND deleted_at IS NULL`,
		targetID, now,
	); err != nil {
		a.logInternalError(r, "admin disable update failed", err)
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	revokedCount, revErr := a.Sessions.RevokeAll(r.Context(), targetID, auth.RevokeReasonAccountDisabled)
	if revErr != nil {
		a.logInternalError(r, "admin disable revoke sessions failed", revErr)
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	a.recordAdminAudit(r, sub, "admin.user.disable", targetID, map[string]any{
		"reason":           reason,
		"sessions_revoked": revokedCount,
	})

	u, err := a.loadAdminUser(r.Context(), targetID)
	if err != nil {
		a.logInternalError(r, "admin disable reload failed", err)
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, u)
}

func (a *App) handleAdminEnableUser(w http.ResponseWriter, r *http.Request) {
	sub, ok := rbac.SubjectFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	targetID := r.PathValue("id")
	if !isUUIDString(targetID) {
		httpx.WriteError(w, r, httpx.CodeNotFound)
		return
	}
	var req containPayload
	if err := httpx.DecodeJSON(w, r, &req); err != nil {
		return
	}
	reason, err := validateContainReason(req.Reason)
	if err != nil {
		httpx.WriteError(w, r, httpx.CodeInvalidInput)
		return
	}
	if a.Pool == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	var (
		currentStatus string
		verifiedAt    *time.Time
	)
	err = a.Pool.QueryRow(r.Context(), `
		SELECT status, email_verified_at
		  FROM users
		 WHERE id = $1::uuid
		   AND deleted_at IS NULL`,
		targetID,
	).Scan(&currentStatus, &verifiedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			httpx.WriteError(w, r, httpx.CodeNotFound)
			return
		}
		a.logInternalError(r, "admin enable lookup failed", err)
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}
	if verifiedAt == nil || currentStatus == "active" {
		httpx.WriteError(w, r, httpx.CodeConflict)
		return
	}

	if _, err := a.Pool.Exec(r.Context(), `
		UPDATE users
		   SET status = 'active',
		       disabled_at = NULL
		 WHERE id = $1::uuid
		   AND deleted_at IS NULL
		   AND email_verified_at IS NOT NULL`,
		targetID,
	); err != nil {
		a.logInternalError(r, "admin enable update failed", err)
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	a.recordAdminAudit(r, sub, "admin.user.enable", targetID, map[string]any{
		"reason": reason,
	})

	u, err := a.loadAdminUser(r.Context(), targetID)
	if err != nil {
		a.logInternalError(r, "admin enable reload failed", err)
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, u)
}

func (a *App) handleAdminUnlockUser(w http.ResponseWriter, r *http.Request) {
	sub, ok := rbac.SubjectFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	targetID := r.PathValue("id")
	if !isUUIDString(targetID) {
		httpx.WriteError(w, r, httpx.CodeNotFound)
		return
	}
	var req containPayload
	if err := httpx.DecodeJSON(w, r, &req); err != nil {
		return
	}
	reason, err := validateContainReason(req.Reason)
	if err != nil {
		httpx.WriteError(w, r, httpx.CodeInvalidInput)
		return
	}
	if a.Pool == nil || a.Config == nil || a.Config.Hasher == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	var (
		email         string
		currentStatus string
	)
	err = a.Pool.QueryRow(r.Context(), `
		SELECT email, status
		  FROM users
		 WHERE id = $1::uuid
		   AND deleted_at IS NULL`,
		targetID,
	).Scan(&email, &currentStatus)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			httpx.WriteError(w, r, httpx.CodeNotFound)
			return
		}
		a.logInternalError(r, "admin unlock lookup failed", err)
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}
	if currentStatus == "disabled" || currentStatus == "pending" {
		httpx.WriteError(w, r, httpx.CodeConflict)
		return
	}

	keyHash, err := a.Config.Hasher.SumString(crypto.PurposeLoginThrottle, "account:"+strings.ToLower(strings.TrimSpace(email)))
	if err != nil {
		a.logInternalError(r, "admin unlock hash failed", err)
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}
	if _, err := a.Pool.Exec(r.Context(), `
		DELETE FROM login_throttle
		 WHERE kind = 'account'
		   AND key_hash = $1`,
		keyHash,
	); err != nil {
		a.logInternalError(r, "admin unlock throttle clear failed", err)
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	if _, err := a.Pool.Exec(r.Context(), `
		UPDATE users
		   SET status = 'active'
		 WHERE id = $1::uuid
		   AND status = 'locked'
		   AND deleted_at IS NULL`,
		targetID,
	); err != nil {
		a.logInternalError(r, "admin unlock status update failed", err)
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	a.recordAdminAudit(r, sub, "admin.user.unlock", targetID, map[string]any{
		"reason": reason,
	})

	u, err := a.loadAdminUser(r.Context(), targetID)
	if err != nil {
		a.logInternalError(r, "admin unlock reload failed", err)
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, u)
}

func (a *App) handleAdminForceLogout(w http.ResponseWriter, r *http.Request) {
	sub, ok := rbac.SubjectFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	targetID := r.PathValue("id")
	if !isUUIDString(targetID) {
		httpx.WriteError(w, r, httpx.CodeNotFound)
		return
	}
	var req containPayload
	if err := httpx.DecodeJSON(w, r, &req); err != nil {
		return
	}
	reason, err := validateContainReason(req.Reason)
	if err != nil {
		httpx.WriteError(w, r, httpx.CodeInvalidInput)
		return
	}
	if a.Pool == nil || a.Sessions == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	if _, err := a.loadAdminUser(r.Context(), targetID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			httpx.WriteError(w, r, httpx.CodeNotFound)
			return
		}
		a.logInternalError(r, "admin force-logout lookup failed", err)
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	revokedCount, err := a.Sessions.RevokeAll(r.Context(), targetID, auth.RevokeReasonAdminForce)
	if err != nil {
		a.logInternalError(r, "admin force-logout revoke failed", err)
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	a.recordAdminAudit(r, sub, "admin.user.force_logout", targetID, map[string]any{
		"reason":           reason,
		"sessions_revoked": revokedCount,
	})

	u, err := a.loadAdminUser(r.Context(), targetID)
	if err != nil {
		a.logInternalError(r, "admin force-logout reload failed", err)
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, u)
}

func (a *App) recordAdminAudit(r *http.Request, sub rbac.Subject, action, targetUserID string, details map[string]any) {
	if a.Audit == nil {
		return
	}
	name := sub.DisplayName
	if strings.TrimSpace(name) == "" {
		name = "unknown"
	}
	if _, err := a.Audit.Record(r.Context(), audit.Event{
		ActorID:       sub.UserID,
		ActorName:     name,
		IP:            sub.IP,
		UserAgent:     sub.UserAgent,
		Action:        action,
		Resource:      "user:" + targetUserID,
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: sub.CorrelationID,
		Details:       details,
	}); err != nil && a.Log != nil {
		a.Log.ErrorContext(r.Context(), "failed to record admin audit event", "action", action, "error", err.Error())
	}
}

func (a *App) logInternalError(r *http.Request, msg string, err error) {
	if a.Log != nil {
		a.Log.ErrorContext(r.Context(), msg,
			"correlation_id", httpx.CorrelationID(r.Context()),
			"error", err.Error(),
		)
	}
}
