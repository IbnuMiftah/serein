package httpx

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
)

// DefaultMaxBodyBytes is the default request body limit (64 KiB, per openapi.yaml).
const DefaultMaxBodyBytes int64 = 64 << 10

var (
	// ErrUnsupportedMediaType is returned by DecodeJSON when Content-Type is not application/json.
	ErrUnsupportedMediaType = errors.New("httpx: unsupported media type")
	// ErrPayloadTooLarge is returned by DecodeJSON when the body exceeds the configured MaxBytesReader limit.
	ErrPayloadTooLarge = errors.New("httpx: payload too large")
	// ErrInvalidJSON is returned by DecodeJSON for malformed, empty, unknown-field, or multi-value JSON bodies.
	ErrInvalidJSON = errors.New("httpx: invalid json")
)

// LimitBody wraps r.Body with http.MaxBytesReader (defaulting to DefaultMaxBodyBytes when max <= 0).
// Requests with a declared Content-Length above max are rejected immediately with a payload_too_large envelope.
func LimitBody(max int64) func(http.Handler) http.Handler {
	if max <= 0 {
		max = DefaultMaxBodyBytes
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.ContentLength > max {
				WriteError(w, r, CodePayloadTooLarge)
				return
			}
			if r.Body != nil {
				r.Body = http.MaxBytesReader(w, r.Body, max)
			}
			next.ServeHTTP(w, r)
		})
	}
}

// DecodeJSON strictly decodes a single JSON value from r into dst.
// It requires Content-Type: application/json, rejects unknown fields, empty bodies,
// and trailing data, and writes a generic Error envelope on any failure without leaking decoder details.
func DecodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		WriteError(w, r, CodeUnsupportedMediaType)
		return ErrUnsupportedMediaType
	}
	if r.Body == nil {
		WriteError(w, r, CodeInvalidInput, "Invalid request body.")
		return ErrInvalidJSON
	}

	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()

	if err := dec.Decode(dst); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			WriteError(w, r, CodePayloadTooLarge)
			return ErrPayloadTooLarge
		}
		WriteError(w, r, CodeInvalidInput, "Invalid request body.")
		return ErrInvalidJSON
	}

	// Ensure there is no trailing data or second JSON value.
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			WriteError(w, r, CodePayloadTooLarge)
			return ErrPayloadTooLarge
		}
		WriteError(w, r, CodeInvalidInput, "Invalid request body.")
		return ErrInvalidJSON
	}

	return nil
}
