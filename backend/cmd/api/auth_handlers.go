package main

import (
	"errors"
	"log/slog"
	"net/http"

	"serein/backend/internal/auth"
	"serein/backend/internal/httpx"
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
