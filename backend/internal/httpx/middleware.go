package httpx

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log/slog"
	"net/http"
	"time"
)

type ctxKey int

const correlationKey ctxKey = 0

func newCorrelationID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b) // never returns an error in current Go; it aborts on failure
	return hex.EncodeToString(b)
}

// CorrelationID returns the request correlation ID from ctx, or "" if unset.
func CorrelationID(ctx context.Context) string {
	if v, ok := ctx.Value(correlationKey).(string); ok {
		return v
	}
	return ""
}

func requestCorrelationID(w http.ResponseWriter, r *http.Request) string {
	if r != nil {
		if id := CorrelationID(r.Context()); id != "" {
			return id
		}
	}
	if w != nil {
		if id := w.Header().Get("X-Correlation-Id"); id != "" {
			return id
		}
	}
	return ""
}

// WithCorrelationID assigns a unique cryptographic correlation ID to each request
// in both the request context and the X-Correlation-Id response header.
func WithCorrelationID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := newCorrelationID()
		w.Header().Set("X-Correlation-Id", id)
		r = r.WithContext(context.WithValue(r.Context(), correlationKey, id))
		next.ServeHTTP(w, r)
	})
}

// WithSecurityHeaders sets the mandatory baseline security headers on every response
// before the downstream handler runs.
func WithSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// statusRecorder captures the HTTP status code written by downstream handlers.
type statusRecorder struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

func (s *statusRecorder) WriteHeader(code int) {
	if !s.wroteHeader {
		s.status = code
		s.wroteHeader = true
		s.ResponseWriter.WriteHeader(code)
	}
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if !s.wroteHeader {
		s.wroteHeader = true
	}
	return s.ResponseWriter.Write(b)
}

func (s *statusRecorder) Unwrap() http.ResponseWriter {
	return s.ResponseWriter
}

// WithRecover catches panics in downstream handlers, logs full detail internally keyed by
// correlation ID, and returns a generic 500 internal error envelope without leaking details.
func WithRecover(log *slog.Logger) func(http.Handler) http.Handler {
	if log == nil {
		log = slog.Default()
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if p := recover(); p != nil {
					cid := requestCorrelationID(w, r)
					log.Error("panic", "correlation_id", cid, "panic", p)
					WriteError(w, r, CodeInternal)
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}

// WithAccessLog writes one structured access-log line per request containing only safe fields:
// method, path (never query string), status, duration in ms, correlation ID, and client IP.
// Headers, cookies, query parameters, and bodies are never logged.
func WithAccessLog(log *slog.Logger) func(http.Handler) http.Handler {
	if log == nil {
		log = slog.Default()
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
			completed := false
			defer func() {
				if !completed {
					// A panic is unwinding toward WithRecover, which will return 500.
					rec.status = http.StatusInternalServerError
				}
				ip := ClientIP(r)
				ipStr := ""
				if ip.IsValid() {
					ipStr = ip.String()
				}
				log.Info("request",
					"method", r.Method,
					"path", r.URL.Path,
					"status", rec.status,
					"ms", time.Since(start).Milliseconds(),
					"correlation_id", requestCorrelationID(w, r),
					"client_ip", ipStr,
				)
			}()
			next.ServeHTTP(rec, r)
			completed = true
		})
	}
}

// Chain wraps h with mws in order such that mws[0] runs outermost and mws[len(mws)-1] runs innermost.
func Chain(h http.Handler, mws ...func(http.Handler) http.Handler) http.Handler {
	for i := len(mws) - 1; i >= 0; i-- {
		h = mws[i](h)
	}
	return h
}

// Baseline applies the standard Serein middleware stack in fixed order:
// recover -> correlation ID -> security headers -> access log -> body limit (64 KiB).
func Baseline(log *slog.Logger, next http.Handler) http.Handler {
	return Chain(
		next,
		WithRecover(log),
		WithCorrelationID,
		WithSecurityHeaders,
		WithAccessLog(log),
		LimitBody(DefaultMaxBodyBytes),
	)
}
