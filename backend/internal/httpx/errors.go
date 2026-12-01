package httpx

import (
	"encoding/json"
	"net/http"
	"strconv"
)

// Code is an error code from backend/openapi.yaml (components.schemas.Error.properties.code).
type Code string

const (
	CodeInvalidInput          Code = "invalid_input"
	CodeInvalidCredentials    Code = "invalid_credentials"
	CodeTooManyAttempts       Code = "too_many_attempts"
	CodeUnauthenticated       Code = "unauthenticated"
	CodeForbidden             Code = "forbidden"
	CodeSeparationOfDuties    Code = "separation_of_duties"
	CodeMFARequired           Code = "mfa_required"
	CodeInvalidMFACode        Code = "invalid_mfa_code"
	CodeMFAEnrollmentRequired Code = "mfa_enrollment_required"
	CodeCaptchaFailed         Code = "captcha_failed"
	CodeNotFound              Code = "not_found"
	CodeConflict              Code = "conflict"
	CodePayloadTooLarge       Code = "payload_too_large"
	CodeUnsupportedMediaType  Code = "unsupported_media_type"
	CodeRateLimited           Code = "rate_limited"
	CodeInternal              Code = "internal"
)

type codeSpec struct {
	status     int
	defaultMsg string
}

var codeSpecs = map[Code]codeSpec{
	CodeInvalidInput:          {http.StatusBadRequest, "Invalid input."},
	CodeCaptchaFailed:         {http.StatusBadRequest, "Verification failed. Try again."},
	CodeInvalidCredentials:    {http.StatusUnauthorized, "That didn't work. Try again."},
	CodeUnauthenticated:       {http.StatusUnauthorized, "Authentication required."},
	CodeMFARequired:           {http.StatusUnauthorized, "Multi-factor authentication required."},
	CodeInvalidMFACode:        {http.StatusUnauthorized, "That didn't work. Try again."},
	CodeForbidden:             {http.StatusForbidden, "You don't have permission to do that."},
	CodeSeparationOfDuties:    {http.StatusForbidden, "Separation of duties blocks this action."},
	CodeMFAEnrollmentRequired: {http.StatusForbidden, "Set up two-factor authentication first."},
	CodeNotFound:              {http.StatusNotFound, "Not found."},
	CodeConflict:              {http.StatusConflict, "Request conflicts with current state."},
	CodePayloadTooLarge:       {http.StatusRequestEntityTooLarge, "Request body too large."},
	CodeUnsupportedMediaType:  {http.StatusUnsupportedMediaType, "Content-Type must be application/json."},
	CodeTooManyAttempts:       {http.StatusTooManyRequests, "Too many attempts. Try again later."},
	CodeRateLimited:           {http.StatusTooManyRequests, "Too many requests. Try again later."},
	CodeInternal:              {http.StatusInternalServerError, "Something went wrong. Try again."},
}

// Error is the standard API error envelope (see backend/openapi.yaml, "Error").
type Error struct {
	Code              Code   `json:"code"`
	Message           string `json:"message"`
	CorrelationID     string `json:"correlation_id"`
	RetryAfterSeconds *int   `json:"retry_after_seconds,omitempty"`
	Status            int    `json:"-"`
}

func (e *Error) Error() string {
	return string(e.Code) + ": " + e.Message
}

// StatusFor returns the HTTP status code mapped to code, or false if unknown.
func StatusFor(code Code) (int, bool) {
	spec, ok := codeSpecs[code]
	return spec.status, ok
}

// WriteJSON writes v as JSON with the given HTTP status code.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// WriteError writes the standard Error JSON envelope for code.
// Unknown codes fail closed to 500 internal.
func WriteError(w http.ResponseWriter, r *http.Request, code Code, msg ...string) {
	writeErrorEnvelope(w, r, code, nil, msg...)
}

// WriteRateLimitError writes a 429 Error JSON envelope with retry_after_seconds and a Retry-After header.
func WriteRateLimitError(w http.ResponseWriter, r *http.Request, code Code, retryAfterSeconds int, msg ...string) {
	if code != CodeTooManyAttempts && code != CodeRateLimited {
		WriteError(w, r, code, msg...)
		return
	}
	if retryAfterSeconds < 0 {
		retryAfterSeconds = 0
	}
	w.Header().Set("Retry-After", strconv.Itoa(retryAfterSeconds))
	writeErrorEnvelope(w, r, code, &retryAfterSeconds, msg...)
}

func writeErrorEnvelope(w http.ResponseWriter, r *http.Request, code Code, retryAfter *int, msg ...string) {
	spec, ok := codeSpecs[code]
	if !ok {
		code = CodeInternal
		spec = codeSpecs[CodeInternal]
		msg = nil
		retryAfter = nil
	}
	text := spec.defaultMsg
	if len(msg) > 0 && msg[0] != "" {
		text = msg[0]
	}
	cid := requestCorrelationID(w, r)
	WriteJSON(w, spec.status, Error{
		Code:              code,
		Message:           text,
		CorrelationID:     cid,
		RetryAfterSeconds: retryAfter,
		Status:            spec.status,
	})
}
