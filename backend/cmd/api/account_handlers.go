package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/smtp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"serein/backend/internal/auth"
	"serein/backend/internal/httpx"
	"serein/backend/internal/rbac"
	"serein/backend/internal/users"
)

const (
	defaultSessionPageLimit = 25
	maxSessionPageLimit     = 100
)

type smtpAccountMailer struct {
	host    string
	port    int
	from    string
	timeout time.Duration
	log     *slog.Logger
}

func newSMTPAccountMailer(host string, port int, from string, log *slog.Logger) *smtpAccountMailer {
	host = strings.TrimSpace(host)
	if host == "" || port < 1 || port > 65535 {
		return nil
	}
	from = strings.TrimSpace(from)
	if from == "" || strings.ContainsAny(from, "\r\n\x00") || !strings.Contains(from, "@") {
		from = "no-reply@serein.local"
	}
	if log == nil {
		log = slog.Default()
	}
	return &smtpAccountMailer{
		host:    host,
		port:    port,
		from:    from,
		timeout: 5 * time.Second,
		log:     log,
	}
}

func (m *smtpAccountMailer) SendPasswordReset(ctx context.Context, toEmail, resetToken string) error {
	body := "Use the single-use token below within 15 minutes to reset your Serein password:\r\n\r\n" +
		resetToken + "\r\n\r\nIf you did not request a password reset, you can ignore this message."
	return m.sendPlain(ctx, toEmail, "Serein password reset", body)
}

func (m *smtpAccountMailer) SendEmailChangeCode(ctx context.Context, toEmail, code string) error {
	body := "Your Serein email-change verification code is: " + code +
		"\r\n\r\nThis code expires in 15 minutes. If you did not request this change, secure your account immediately."
	return m.sendPlain(ctx, toEmail, "Verify your new Serein email address", body)
}

func (m *smtpAccountMailer) sendPlain(ctx context.Context, toEmail, subject, body string) error {
	to := strings.TrimSpace(toEmail)
	if to == "" || strings.ContainsAny(to, "\r\n\x00") || !strings.Contains(to, "@") {
		return users.ErrInvalidInput
	}
	if strings.ContainsAny(subject, "\r\n\x00") {
		return users.ErrInvalidInput
	}

	addr := net.JoinHostPort(m.host, strconv.Itoa(m.port))
	dialCtx, cancel := context.WithTimeout(ctx, m.timeout)
	defer cancel()

	var d net.Dialer
	conn, err := d.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		m.log.WarnContext(ctx, "account_smtp_send_failed", "stage", "dial")
		return fmt.Errorf("account smtp dial failed: %w", err)
	}
	deadline := time.Now().Add(m.timeout)
	if dl, ok := dialCtx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	c, err := smtp.NewClient(conn, m.host)
	if err != nil {
		_ = conn.Close()
		m.log.WarnContext(ctx, "account_smtp_send_failed", "stage", "client")
		return fmt.Errorf("account smtp client failed: %w", err)
	}
	defer func() { _ = c.Close() }()

	if err := c.Mail(m.from); err != nil {
		return fmt.Errorf("account smtp MAIL FROM failed: %w", err)
	}
	if err := c.Rcpt(to); err != nil {
		return fmt.Errorf("account smtp RCPT TO failed: %w", err)
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("account smtp DATA failed: %w", err)
	}
	msg := strings.Join([]string{
		"From: " + m.from,
		"To: " + to,
		"Subject: " + subject,
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=UTF-8",
		"",
		body,
		"",
	}, "\r\n")
	if _, err := w.Write([]byte(msg)); err != nil {
		_ = w.Close()
		return fmt.Errorf("account smtp write failed: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("account smtp commit failed: %w", err)
	}
	_ = c.Quit()
	return nil
}

type forgotPasswordPayload struct {
	Email        string `json:"email"`
	CaptchaToken string `json:"captcha_token"`
}

type resetPasswordPayload struct {
	Token       string `json:"token"`
	NewPassword string `json:"new_password"`
	MFACode     string `json:"mfa_code"`
}

type profileUpdatePayload struct {
	DisplayName string `json:"display_name"`
}

type passwordChangePayload struct {
	CurrentPassword string `json:"current_password"`
	NewPassword     string `json:"new_password"`
	MFACode         string `json:"mfa_code"`
}

type emailChangePayload struct {
	NewEmail        string `json:"new_email"`
	CurrentPassword string `json:"current_password"`
}

type emailChangeConfirmPayload struct {
	Code string `json:"code"`
}

type profileResponse struct {
	ID                         string    `json:"id"`
	Email                      string    `json:"email"`
	DisplayName                string    `json:"display_name"`
	Roles                      []string  `json:"roles"`
	EmailVerified              bool      `json:"email_verified"`
	MFAEnabled                 bool      `json:"mfa_enabled"`
	MFAMandatory               bool      `json:"mfa_mandatory"`
	PolicyVersionAccepted      string    `json:"policy_version_accepted"`
	PolicyReacceptanceRequired bool      `json:"policy_reacceptance_required"`
	CreatedAt                  time.Time `json:"created_at"`
}

type sessionItemResponse struct {
	ID         string    `json:"id"`
	Device     string    `json:"device"`
	CreatedAt  time.Time `json:"created_at"`
	LastSeenAt time.Time `json:"last_seen_at"`
	Current    bool      `json:"current"`
	IP         string    `json:"ip,omitempty"`
}

type sessionPageResponse struct {
	Items      []sessionItemResponse `json:"items"`
	NextCursor *string               `json:"next_cursor"`
}

var forgotAcceptedMessage = map[string]string{
	"status":  "accepted",
	"message": "If an active account matches that email, reset instructions have been sent.",
}

func toUsersActor(sub rbac.Subject) users.Actor {
	return users.Actor{
		UserID:        sub.UserID,
		DisplayName:   sub.DisplayName,
		SessionID:     sub.SessionID,
		IP:            sub.IP,
		UserAgent:     sub.UserAgent,
		CorrelationID: sub.CorrelationID,
	}
}

func (a *App) buildProfileResponse(ctx context.Context, p users.Profile) (profileResponse, error) {
	roles := p.Roles
	if roles == nil {
		roles = []string{}
	}
	mfaMandatory := slices.ContainsFunc(roles, func(r string) bool {
		return r == string(rbac.RoleAdmin) || r == string(rbac.RoleSecurityOfficer) || r == string(rbac.RoleAuditor)
	})

	var emailVerified bool
	if err := a.Pool.QueryRow(ctx, `
		SELECT email_verified_at IS NOT NULL
		  FROM users
		 WHERE id = $1::uuid`,
		p.UserID,
	).Scan(&emailVerified); err != nil {
		return profileResponse{}, err
	}

	var policyVer string
	err := a.Pool.QueryRow(ctx, `
		SELECT policy_version
		  FROM policy_acceptances
		 WHERE user_id = $1::uuid
		 ORDER BY accepted_at DESC
		 LIMIT 1`,
		p.UserID,
	).Scan(&policyVer)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return profileResponse{}, err
	}

	return profileResponse{
		ID:                         p.UserID,
		Email:                      p.Email,
		DisplayName:                p.DisplayName,
		Roles:                      roles,
		EmailVerified:              emailVerified,
		MFAEnabled:                 p.MFAEnabled,
		MFAMandatory:               mfaMandatory,
		PolicyVersionAccepted:      policyVer,
		PolicyReacceptanceRequired: false,
		CreatedAt:                  p.CreatedAt,
	}, nil
}

func (a *App) handleForgotPassword(w http.ResponseWriter, r *http.Request) {
	var req forgotPasswordPayload
	if err := httpx.DecodeJSON(w, r, &req); err != nil {
		return
	}
	if a.Users == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	err := a.Users.RequestPasswordReset(r.Context(), users.ForgotPasswordInput{
		Email:         req.Email,
		CaptchaToken:  req.CaptchaToken,
		IP:            httpx.ClientIP(r),
		UserAgent:     r.UserAgent(),
		CorrelationID: httpx.CorrelationID(r.Context()),
	})
	if err != nil {
		a.writeUsersError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusAccepted, forgotAcceptedMessage)
}

func (a *App) handleResetPassword(w http.ResponseWriter, r *http.Request) {
	var req resetPasswordPayload
	if err := httpx.DecodeJSON(w, r, &req); err != nil {
		return
	}
	if a.Users == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	err := a.Users.ConfirmPasswordReset(r.Context(), users.ResetPasswordInput{
		Token:         req.Token,
		NewPassword:   req.NewPassword,
		MFACode:       req.MFACode,
		IP:            httpx.ClientIP(r),
		UserAgent:     r.UserAgent(),
		CorrelationID: httpx.CorrelationID(r.Context()),
	})
	if err != nil {
		a.writeUsersError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) handleGetMe(w http.ResponseWriter, r *http.Request) {
	sub, ok := rbac.SubjectFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	if a.Users == nil || a.Pool == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	p, err := a.Users.GetProfile(r.Context(), sub.UserID)
	if err != nil {
		a.writeUsersError(w, r, err)
		return
	}
	resp, err := a.buildProfileResponse(r.Context(), p)
	if err != nil {
		a.writeUsersError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, resp)
}

func (a *App) handlePatchMe(w http.ResponseWriter, r *http.Request) {
	sub, ok := rbac.SubjectFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	var req profileUpdatePayload
	if err := httpx.DecodeJSON(w, r, &req); err != nil {
		return
	}
	if a.Users == nil || a.Pool == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	p, err := a.Users.UpdateProfile(r.Context(), toUsersActor(sub), req.DisplayName)
	if err != nil {
		a.writeUsersError(w, r, err)
		return
	}
	resp, err := a.buildProfileResponse(r.Context(), p)
	if err != nil {
		a.writeUsersError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, resp)
}

func (a *App) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	sub, ok := rbac.SubjectFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	var req passwordChangePayload
	if err := httpx.DecodeJSON(w, r, &req); err != nil {
		return
	}
	if a.Users == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	err := a.Users.ChangePassword(r.Context(), users.ChangePasswordInput{
		Actor:           toUsersActor(sub),
		CurrentPassword: req.CurrentPassword,
		NewPassword:     req.NewPassword,
		MFACode:         req.MFACode,
	})
	if err != nil {
		a.writeUsersError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) handleStartEmailChange(w http.ResponseWriter, r *http.Request) {
	sub, ok := rbac.SubjectFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	var req emailChangePayload
	if err := httpx.DecodeJSON(w, r, &req); err != nil {
		return
	}
	if a.Users == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	err := a.Users.StartEmailChange(r.Context(), toUsersActor(sub), req.CurrentPassword, req.NewEmail)
	if err != nil {
		a.writeUsersError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusAccepted, map[string]string{
		"status":  "accepted",
		"message": "Check your new email address for a verification code.",
	})
}

func (a *App) handleConfirmEmailChange(w http.ResponseWriter, r *http.Request) {
	sub, ok := rbac.SubjectFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	var req emailChangeConfirmPayload
	if err := httpx.DecodeJSON(w, r, &req); err != nil {
		return
	}
	if a.Users == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	if _, err := a.Users.ConfirmEmailChange(r.Context(), toUsersActor(sub), req.Code); err != nil {
		a.writeUsersError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) handleListMySessions(w http.ResponseWriter, r *http.Request) {
	sub, ok := rbac.SubjectFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	if a.Users == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	limit := defaultSessionPageLimit
	if rawLimit := r.URL.Query().Get("limit"); rawLimit != "" {
		n, err := strconv.Atoi(rawLimit)
		if err != nil || n < 1 || n > maxSessionPageLimit {
			httpx.WriteError(w, r, httpx.CodeInvalidInput)
			return
		}
		limit = n
	}

	offset := 0
	if rawCursor := r.URL.Query().Get("cursor"); rawCursor != "" {
		dec, err := base64.RawURLEncoding.DecodeString(rawCursor)
		if err != nil {
			httpx.WriteError(w, r, httpx.CodeInvalidInput)
			return
		}
		n, err := strconv.Atoi(string(dec))
		if err != nil || n < 0 {
			httpx.WriteError(w, r, httpx.CodeInvalidInput)
			return
		}
		offset = n
	}

	all, err := a.Users.ListSessions(r.Context(), sub.UserID, sub.SessionID)
	if err != nil {
		a.writeUsersError(w, r, err)
		return
	}
	if offset > len(all) {
		offset = len(all)
	}
	end := offset + limit
	var nextCursor *string
	if end < len(all) {
		c := base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(end)))
		nextCursor = &c
	} else {
		end = len(all)
	}

	items := make([]sessionItemResponse, 0, end-offset)
	for _, s := range all[offset:end] {
		dev := s.Device
		if dev == "" {
			dev = s.UserAgent
		}
		items = append(items, sessionItemResponse{
			ID:         s.ID,
			Device:     dev,
			CreatedAt:  s.CreatedAt,
			LastSeenAt: s.LastSeenAt,
			Current:    s.IsCurrent,
			IP:         s.IP,
		})
	}
	httpx.WriteJSON(w, http.StatusOK, sessionPageResponse{
		Items:      items,
		NextCursor: nextCursor,
	})
}

func (a *App) handleDeleteMySession(w http.ResponseWriter, r *http.Request) {
	sub, ok := rbac.SubjectFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	if a.Users == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	if err := a.Users.RevokeSession(r.Context(), toUsersActor(sub), r.PathValue("id")); err != nil {
		a.writeUsersError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) handleRevokeOtherSessions(w http.ResponseWriter, r *http.Request) {
	sub, ok := rbac.SubjectFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	if a.Users == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	if _, err := a.Users.RevokeOtherSessions(r.Context(), toUsersActor(sub), sub.SessionID); err != nil {
		a.writeUsersError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) writeUsersError(w http.ResponseWriter, r *http.Request, err error) {
	var pv *users.PolicyViolationError
	switch {
	case errors.Is(err, auth.ErrCaptchaFailed):
		httpx.WriteError(w, r, httpx.CodeCaptchaFailed)
	case errors.As(err, &pv):
		httpx.WriteError(w, r, httpx.CodeInvalidInput, "Password does not meet security requirements.")
	case errors.Is(err, users.ErrInvalidInput), errors.Is(err, users.ErrInvalidToken):
		httpx.WriteError(w, r, httpx.CodeInvalidInput)
	case errors.Is(err, users.ErrInvalidCredentials):
		httpx.WriteError(w, r, httpx.CodeInvalidCredentials)
	case errors.Is(err, users.ErrMFARequired):
		httpx.WriteError(w, r, httpx.CodeMFARequired)
	case errors.Is(err, users.ErrInvalidMFACode):
		httpx.WriteError(w, r, httpx.CodeInvalidMFACode)
	case errors.Is(err, users.ErrConflict):
		httpx.WriteError(w, r, httpx.CodeConflict)
	case errors.Is(err, users.ErrNotFound):
		httpx.WriteError(w, r, httpx.CodeNotFound)
	default:
		if a.Log != nil {
			a.Log.ErrorContext(r.Context(), "account handler failed",
				"correlation_id", httpx.CorrelationID(r.Context()),
				"error", err.Error(),
			)
		}
		httpx.WriteError(w, r, httpx.CodeInternal)
	}
}
