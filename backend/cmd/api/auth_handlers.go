package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"slices"
	"strings"

	"serein/backend/internal/auth"
	"serein/backend/internal/httpx"
	"serein/backend/internal/rbac"
)

type registerRequest struct {
	Email         string `json:"email"`
	DisplayName   string `json:"display_name"`
	Password      string `json:"password"`
	PolicyVersion string `json:"policy_version"`
	CaptchaToken  string `json:"captcha_token"`
}

type verifyEmailRequest struct {
	Email string `json:"email"`
	Code  string `json:"code"`
}

type resendVerificationRequest struct {
	Email        string `json:"email"`
	CaptchaToken string `json:"captcha_token"`
}

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type refreshRequest struct {
	RefreshToken string `json:"refresh_token"`
}

type logoutRequest struct {
	RefreshToken string `json:"refresh_token"`
}

type userSummaryResponse struct {
	ID          string   `json:"id"`
	Email       string   `json:"email"`
	DisplayName string   `json:"display_name"`
	Roles       []string `json:"roles"`
}

type tokenPairResponse struct {
	TokenType        string              `json:"token_type"`
	AccessToken      string              `json:"access_token"`
	AccessExpiresIn  int                 `json:"access_expires_in"`
	RefreshToken     string              `json:"refresh_token"`
	RefreshExpiresIn int                 `json:"refresh_expires_in"`
	User             userSummaryResponse `json:"user"`
}

var acceptedMessage = map[string]string{
	"status":  "accepted",
	"message": "If the details are valid, check your email for a verification code.",
}

func (a *App) handleHealthz(w http.ResponseWriter, r *http.Request) {
	httpx.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (a *App) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req registerRequest
	if err := httpx.DecodeJSON(w, r, &req); err != nil {
		return
	}
	err := a.Register.Register(r.Context(), auth.RegisterInput{
		Email:         req.Email,
		DisplayName:   req.DisplayName,
		Password:      req.Password,
		PolicyVersion: req.PolicyVersion,
		CaptchaToken:  req.CaptchaToken,
		IP:            httpx.ClientIP(r),
		UserAgent:     r.UserAgent(),
		CorrelationID: httpx.CorrelationID(r.Context()),
	})
	if err != nil {
		writeAuthError(w, r, a.Log, err)
		return
	}
	httpx.WriteJSON(w, http.StatusAccepted, acceptedMessage)
}

func (a *App) handleVerifyEmail(w http.ResponseWriter, r *http.Request) {
	var req verifyEmailRequest
	if err := httpx.DecodeJSON(w, r, &req); err != nil {
		return
	}
	err := a.Register.VerifyEmail(r.Context(), auth.VerifyEmailInput{
		Email:         req.Email,
		Code:          req.Code,
		IP:            httpx.ClientIP(r),
		UserAgent:     r.UserAgent(),
		CorrelationID: httpx.CorrelationID(r.Context()),
	})
	if err != nil {
		writeAuthError(w, r, a.Log, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) handleResendVerification(w http.ResponseWriter, r *http.Request) {
	var req resendVerificationRequest
	if err := httpx.DecodeJSON(w, r, &req); err != nil {
		return
	}
	err := a.Register.ResendVerification(r.Context(), auth.ResendVerificationInput{
		Email:         req.Email,
		CaptchaToken:  req.CaptchaToken,
		IP:            httpx.ClientIP(r),
		UserAgent:     r.UserAgent(),
		CorrelationID: httpx.CorrelationID(r.Context()),
	})
	if err != nil {
		writeAuthError(w, r, a.Log, err)
		return
	}
	httpx.WriteJSON(w, http.StatusAccepted, acceptedMessage)
}

func (a *App) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req loginRequest
	if err := httpx.DecodeJSON(w, r, &req); err != nil {
		return
	}
	if a.Login == nil || a.Sessions == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	ip := httpx.ClientIP(r)
	authed, err := a.Login.Login(r.Context(), auth.LoginInput{
		Email:         req.Email,
		Password:      req.Password,
		IP:            ip,
		UserAgent:     r.UserAgent(),
		CorrelationID: httpx.CorrelationID(r.Context()),
	})
	if err != nil {
		var throttleErr *auth.TooManyAttemptsError
		switch {
		case errors.As(err, &throttleErr):
			retrySec := int(math.Ceil(throttleErr.RetryAfter.Seconds()))
			if retrySec < 1 && throttleErr.RetryAfter > 0 {
				retrySec = 1
			}
			httpx.WriteRateLimitError(w, r, httpx.CodeTooManyAttempts, retrySec)
		case errors.Is(err, auth.ErrInvalidInput):
			httpx.WriteError(w, r, httpx.CodeInvalidInput)
		case errors.Is(err, auth.ErrInvalidCredentials):
			httpx.WriteError(w, r, httpx.CodeInvalidCredentials)
		default:
			if a.Log != nil {
				a.Log.ErrorContext(r.Context(), "login handler failed",
					"correlation_id", httpx.CorrelationID(r.Context()),
					"error", err.Error(),
				)
			}
			httpx.WriteError(w, r, httpx.CodeInternal)
		}
		return
	}

	pair, err := a.Sessions.Create(r.Context(), authed.UserID, auth.SessionMeta{
		IP:        ip,
		UserAgent: r.UserAgent(),
	})
	if err != nil {
		if a.Log != nil {
			a.Log.ErrorContext(r.Context(), "session creation failed",
				"correlation_id", httpx.CorrelationID(r.Context()),
				"error", err.Error(),
			)
		}
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	roles := authed.Roles
	if roles == nil {
		roles = []string{}
	}
	httpx.WriteJSON(w, http.StatusOK, tokenPairResponse{
		TokenType:        pair.TokenType,
		AccessToken:      pair.AccessToken,
		AccessExpiresIn:  pair.AccessExpiresIn,
		RefreshToken:     pair.RefreshToken,
		RefreshExpiresIn: pair.RefreshExpiresIn,
		User: userSummaryResponse{
			ID:          authed.UserID,
			Email:       authed.Email,
			DisplayName: authed.DisplayName,
			Roles:       roles,
		},
	})
}

func (a *App) handleRefresh(w http.ResponseWriter, r *http.Request) {
	var req refreshRequest
	if err := httpx.DecodeJSON(w, r, &req); err != nil {
		return
	}
	if strings.TrimSpace(req.RefreshToken) == "" {
		httpx.WriteError(w, r, httpx.CodeInvalidInput)
		return
	}
	if a.Sessions == nil || a.Pool == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	pair, err := a.Sessions.Refresh(r.Context(), req.RefreshToken, auth.SessionMeta{
		IP:        httpx.ClientIP(r),
		UserAgent: r.UserAgent(),
	})
	if err != nil {
		if errors.Is(err, auth.ErrInvalidToken) || errors.Is(err, auth.ErrTokenReuse) {
			httpx.WriteError(w, r, httpx.CodeUnauthenticated, "That didn't work. Try again.")
			return
		}
		if a.Log != nil {
			a.Log.ErrorContext(r.Context(), "refresh handler failed",
				"correlation_id", httpx.CorrelationID(r.Context()),
				"error", err.Error(),
			)
		}
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	claims, err := a.Sessions.Validate(r.Context(), pair.AccessToken)
	if err != nil {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated, "That didn't work. Try again.")
		return
	}
	user, err := a.loadUserSummary(r.Context(), claims.UserID)
	if err != nil {
		if a.Log != nil {
			a.Log.ErrorContext(r.Context(), "load user summary after refresh failed",
				"correlation_id", httpx.CorrelationID(r.Context()),
				"error", err.Error(),
			)
		}
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	httpx.WriteJSON(w, http.StatusOK, tokenPairResponse{
		TokenType:        pair.TokenType,
		AccessToken:      pair.AccessToken,
		AccessExpiresIn:  pair.AccessExpiresIn,
		RefreshToken:     pair.RefreshToken,
		RefreshExpiresIn: pair.RefreshExpiresIn,
		User:             user,
	})
}

func (a *App) handleLogout(w http.ResponseWriter, r *http.Request) {
	sub, ok := rbac.SubjectFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	if r.ContentLength > 0 || r.Header.Get("Content-Type") != "" {
		var req logoutRequest
		if err := httpx.DecodeJSON(w, r, &req); err != nil {
			return
		}
	}
	if a.Sessions == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}
	if err := a.Sessions.Logout(r.Context(), sub.SessionID); err != nil {
		if errors.Is(err, auth.ErrInvalidToken) {
			httpx.WriteError(w, r, httpx.CodeUnauthenticated)
			return
		}
		if a.Log != nil {
			a.Log.ErrorContext(r.Context(), "logout handler failed",
				"correlation_id", httpx.CorrelationID(r.Context()),
				"error", err.Error(),
			)
		}
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) loadUserSummary(ctx context.Context, userID string) (userSummaryResponse, error) {
	var u userSummaryResponse
	if err := a.Pool.QueryRow(ctx, `
		SELECT id::text, email, display_name
		  FROM users
		 WHERE id = $1::uuid
		   AND deleted_at IS NULL`,
		userID,
	).Scan(&u.ID, &u.Email, &u.DisplayName); err != nil {
		return userSummaryResponse{}, fmt.Errorf("load user summary: %w", err)
	}
	roleNames := []string{}
	if a.Authz != nil {
		roles, err := a.Authz.LoadActiveRoles(ctx, userID)
		if err != nil {
			return userSummaryResponse{}, fmt.Errorf("load user roles: %w", err)
		}
		for _, r := range roles {
			roleNames = append(roleNames, string(r))
		}
	}
	slices.Sort(roleNames)
	u.Roles = roleNames
	return u, nil
}

func writeAuthError(w http.ResponseWriter, r *http.Request, log *slog.Logger, err error) {
	var pv *auth.PolicyViolationError
	switch {
	case errors.Is(err, auth.ErrCaptchaFailed):
		httpx.WriteError(w, r, httpx.CodeCaptchaFailed)
	case errors.As(err, &pv):
		httpx.WriteError(w, r, httpx.CodeInvalidInput, "Password does not meet security requirements.")
	case errors.Is(err, auth.ErrInvalidInput):
		httpx.WriteError(w, r, httpx.CodeInvalidInput)
	case errors.Is(err, auth.ErrInvalidVerifyCode):
		httpx.WriteError(w, r, httpx.CodeInvalidInput, "Invalid or expired verification code.")
	default:
		if log != nil {
			log.ErrorContext(r.Context(), "auth handler failed",
				"correlation_id", httpx.CorrelationID(r.Context()),
				"error", err.Error(),
			)
		}
		httpx.WriteError(w, r, httpx.CodeInternal)
	}
}
