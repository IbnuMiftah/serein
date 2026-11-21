// Command api is the Serein API server.
//
// T0.3 spike version: only GET /healthz, plus the baseline every route will
// inherit (correlation id, security headers, panic recovery, generic errors,
// structured logs, server timeouts, graceful shutdown).
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

type ctxKey int

const correlationKey ctxKey = 0

// apiError is the standard error envelope (see backend/openapi.yaml, "Error").
type apiError struct {
	Code          string `json:"code"`
	Message       string `json:"message"`
	CorrelationID string `json:"correlation_id"`
}

func newCorrelationID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b) // never returns an error in current Go; it aborts on failure
	return hex.EncodeToString(b)
}

func correlationID(ctx context.Context) string {
	if v, ok := ctx.Value(correlationKey).(string); ok {
		return v
	}
	return ""
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, r *http.Request, status int, code, msg string) {
	writeJSON(w, status, apiError{Code: code, Message: msg, CorrelationID: correlationID(r.Context())})
}

// statusRecorder remembers the status code for logging.
type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (s *statusRecorder) WriteHeader(code int) {
	s.status = code
	s.ResponseWriter.WriteHeader(code)
}

// withBaseline adds: correlation id, security headers, panic recovery with a
// generic error, and one structured access-log line (path only, never the query
// string, so a token placed in a URL could not leak into logs).
func withBaseline(log *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		id := newCorrelationID()
		r = r.WithContext(context.WithValue(r.Context(), correlationKey, id))

		h := w.Header()
		h.Set("X-Correlation-Id", id)
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")

		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			if p := recover(); p != nil {
				// Full detail goes to the internal log only, keyed by correlation id.
				log.Error("panic", "correlation_id", id, "panic", p)
				rec.status = http.StatusInternalServerError
				writeError(w, r, http.StatusInternalServerError, "internal", "Something went wrong. Try again.")
			}
			log.Info("request", "method", r.Method, "path", r.URL.Path,
				"status", rec.status, "ms", time.Since(start).Milliseconds(), "correlation_id", id)
		}()
		next.ServeHTTP(rec, r)
	})
}

func newMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	// Anything else: generic envelope, never Go's default text responses.
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, r, http.StatusNotFound, "not_found", "Not found.")
	})
	return mux
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	addr := os.Getenv("SEREIN_ADDR")
	if addr == "" {
		addr = ":8080"
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           withBaseline(log, newMux()),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}

	stop, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	go func() {
		log.Info("system_event", "event", "startup", "addr", addr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("system_event", "event", "listen_failed", "err", err.Error())
			cancel()
		}
	}()

	<-stop.Done()
	log.Info("system_event", "event", "shutdown_started")
	ctx, done := context.WithTimeout(context.Background(), 10*time.Second)
	defer done()
	if err := srv.Shutdown(ctx); err != nil {
		log.Error("system_event", "event", "shutdown_failed", "err", err.Error())
		os.Exit(1)
	}
	log.Info("system_event", "event", "shutdown_complete")
}
