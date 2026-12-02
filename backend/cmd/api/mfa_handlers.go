package main

import (
	"context"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"

	"serein/backend/internal/httpx"
	"serein/backend/internal/mfa"
	"serein/backend/internal/rbac"
)

type mfaEnrollResponse struct {
	OTPAuthURI string `json:"otpauth_uri"`
	ManualKey  string `json:"manual_key"`
}

type mfaCodePayload struct {
	Code string `json:"code"`
}

type backupCodesResponse struct {
	BackupCodes []string `json:"backup_codes"`
}

type mfaPasswordCodePayload struct {
	Password string `json:"password"`
	Code     string `json:"code"`
}

func toMFAActor(sub rbac.Subject) mfa.Actor {
	return mfa.Actor{
		UserID:        sub.UserID,
		DisplayName:   sub.DisplayName,
		IP:            sub.IP,
		UserAgent:     sub.UserAgent,
		CorrelationID: sub.CorrelationID,
	}
}

func (a *App) verifyUserPassword(ctx context.Context, userID, password string) (bool, error) {
	if a.Pool == nil || a.pwHasher == nil || password == "" {
		return false, nil
	}
	var passwordHash string
	err := a.Pool.QueryRow(ctx, `
		SELECT c.password_hash
		  FROM credentials c
		  JOIN users u ON u.id = c.user_id
		 WHERE u.id = $1::uuid
		   AND u.status = 'active'
		   AND u.deleted_at IS NULL`,
		userID,
	).Scan(&passwordHash)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, err
	}
	matched, _, err := a.pwHasher.Verify(ctx, password, passwordHash)
	if err != nil {
		return false, nil
	}
	return matched, nil
}

func (a *App) verifyMFACodeAny(ctx context.Context, actor mfa.Actor, code string) error {
	if a.MFA == nil {
		return errors.New("mfa service unavailable")
	}
	err := a.MFA.VerifyTOTP(ctx, actor, code)
	if err == nil {
		return nil
	}
	if errors.Is(err, mfa.ErrNotEnrolled) {
		return err
	}
	if bErr := a.MFA.VerifyBackupCode(ctx, actor, code); bErr == nil {
		return nil
	}
	return mfa.ErrInvalidMFACode
}

func (a *App) handleMFAEnroll(w http.ResponseWriter, r *http.Request) {
	sub, ok := rbac.SubjectFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	if a.MFA == nil || a.Pool == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	var email string
	err := a.Pool.QueryRow(r.Context(), `
		SELECT email
		  FROM users
		 WHERE id = $1::uuid
		   AND status = 'active'
		   AND deleted_at IS NULL`,
		sub.UserID,
	).Scan(&email)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			httpx.WriteError(w, r, httpx.CodeUnauthenticated)
			return
		}
		a.writeMFAError(w, r, err)
		return
	}

	enr, err := a.MFA.StartEnrollment(r.Context(), toMFAActor(sub), email)
	if err != nil {
		a.writeMFAError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, mfaEnrollResponse{
		OTPAuthURI: enr.OTPAuthURI,
		ManualKey:  enr.SecretBase32,
	})
}

func (a *App) handleMFAEnable(w http.ResponseWriter, r *http.Request) {
	sub, ok := rbac.SubjectFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	var req mfaCodePayload
	if err := httpx.DecodeJSON(w, r, &req); err != nil {
		return
	}
	if a.MFA == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	codes, err := a.MFA.Enable(r.Context(), toMFAActor(sub), req.Code)
	if err != nil {
		a.writeMFAError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, backupCodesResponse{BackupCodes: codes})
}

func (a *App) handleMFARegenerateBackupCodes(w http.ResponseWriter, r *http.Request) {
	sub, ok := rbac.SubjectFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	var req mfaPasswordCodePayload
	if err := httpx.DecodeJSON(w, r, &req); err != nil {
		return
	}
	if a.MFA == nil || a.Pool == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}
	if req.Password == "" || req.Code == "" {
		httpx.WriteError(w, r, httpx.CodeInvalidInput)
		return
	}

	matched, err := a.verifyUserPassword(r.Context(), sub.UserID, req.Password)
	if err != nil {
		a.writeMFAError(w, r, err)
		return
	}
	if !matched {
		httpx.WriteError(w, r, httpx.CodeInvalidCredentials)
		return
	}

	actor := toMFAActor(sub)
	if err := a.verifyMFACodeAny(r.Context(), actor, req.Code); err != nil {
		a.writeMFAError(w, r, err)
		return
	}

	codes, err := a.MFA.RegenerateBackupCodes(r.Context(), actor)
	if err != nil {
		a.writeMFAError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, backupCodesResponse{BackupCodes: codes})
}

func (a *App) handleMFADisable(w http.ResponseWriter, r *http.Request) {
	sub, ok := rbac.SubjectFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	var req mfaPasswordCodePayload
	if err := httpx.DecodeJSON(w, r, &req); err != nil {
		return
	}
	if a.MFA == nil || a.Pool == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}
	if req.Password == "" || req.Code == "" {
		httpx.WriteError(w, r, httpx.CodeInvalidInput)
		return
	}

	matched, err := a.verifyUserPassword(r.Context(), sub.UserID, req.Password)
	if err != nil {
		a.writeMFAError(w, r, err)
		return
	}
	if !matched {
		httpx.WriteError(w, r, httpx.CodeInvalidCredentials)
		return
	}

	actor := toMFAActor(sub)
	if err := a.verifyMFACodeAny(r.Context(), actor, req.Code); err != nil {
		a.writeMFAError(w, r, err)
		return
	}

	if err := a.MFA.Disable(r.Context(), actor); err != nil {
		a.writeMFAError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) writeMFAError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, mfa.ErrAlreadyEnabled):
		httpx.WriteError(w, r, httpx.CodeConflict)
	case errors.Is(err, mfa.ErrNotEnrolled):
		httpx.WriteError(w, r, httpx.CodeNotFound)
	case errors.Is(err, mfa.ErrInvalidMFACode):
		httpx.WriteError(w, r, httpx.CodeInvalidMFACode)
	case errors.Is(err, mfa.ErrMFAEnrollmentRequired):
		httpx.WriteError(w, r, httpx.CodeMFAEnrollmentRequired)
	default:
		if a.Log != nil {
			a.Log.ErrorContext(r.Context(), "mfa handler failed",
				"correlation_id", httpx.CorrelationID(r.Context()),
				"error", err.Error(),
			)
		}
		httpx.WriteError(w, r, httpx.CodeInternal)
	}
}
