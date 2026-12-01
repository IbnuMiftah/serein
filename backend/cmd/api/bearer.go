package main

import (
	"net/http"
	"strings"

	"serein/backend/internal/httpx"
	"serein/backend/internal/rbac"
)

func (a *App) bearerAuthenticate(r *http.Request) (rbac.Subject, error) {
	if a.Sessions == nil || a.Pool == nil {
		return rbac.Subject{}, rbac.ErrUnauthenticated
	}
	authHeaders := r.Header.Values("Authorization")
	if len(authHeaders) != 1 {
		return rbac.Subject{}, rbac.ErrUnauthenticated
	}
	scheme, token, ok := strings.Cut(authHeaders[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || token == "" || strings.ContainsAny(token, " \t\r\n") {
		return rbac.Subject{}, rbac.ErrUnauthenticated
	}

	claims, err := a.Sessions.Validate(r.Context(), token)
	if err != nil {
		return rbac.Subject{}, rbac.ErrUnauthenticated
	}

	var displayName string
	err = a.Pool.QueryRow(r.Context(), `
		SELECT display_name
		  FROM users
		 WHERE id = $1::uuid
		   AND status = 'active'
		   AND deleted_at IS NULL`,
		claims.UserID,
	).Scan(&displayName)
	if err != nil {
		return rbac.Subject{}, rbac.ErrUnauthenticated
	}

	return rbac.Subject{
		UserID:        claims.UserID,
		DisplayName:   displayName,
		SessionID:     claims.SessionID,
		IP:            httpx.ClientIP(r),
		UserAgent:     r.UserAgent(),
		CorrelationID: httpx.CorrelationID(r.Context()),
	}, nil
}
