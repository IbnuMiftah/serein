package main

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"serein/backend/internal/config"
	"serein/backend/internal/httpx"
)

func testHandler() http.Handler {
	app := &App{
		Log: slog.New(slog.NewJSONHandler(io.Discard, nil)),
	}
	return app.routes()
}

var wantHeaders = map[string]string{
	"Strict-Transport-Security": "max-age=63072000; includeSubDomains",
	"Content-Security-Policy":   "default-src 'none'; frame-ancestors 'none'",
	"X-Content-Type-Options":    "nosniff",
	"X-Frame-Options":           "DENY",
	"Referrer-Policy":           "no-referrer",
	"Cache-Control":             "no-store",
}

func TestHealthzOKWithSecurityHeaders(t *testing.T) {
	rec := httptest.NewRecorder()
	testHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body["status"] != "ok" {
		t.Fatalf("body = %q, want {\"status\":\"ok\"}", rec.Body.String())
	}
	for k, want := range wantHeaders {
		if got := rec.Header().Get(k); got != want {
			t.Errorf("header %s = %q, want %q", k, got, want)
		}
	}
	if rec.Header().Get("X-Correlation-Id") == "" {
		t.Error("missing X-Correlation-Id")
	}
}

func TestUnknownRouteUsesErrorEnvelope(t *testing.T) {
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/nope"}, {http.MethodPost, "/healthz"}, {http.MethodGet, "/v1/admin/users"},
	} {
		rec := httptest.NewRecorder()
		testHandler().ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("%s %s: status = %d, want 404", tc.method, tc.path, rec.Code)
		}
		var e httpx.Error
		if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
			t.Fatalf("%s %s: not an error envelope: %q", tc.method, tc.path, rec.Body.String())
		}
		if e.Code != httpx.CodeNotFound || e.CorrelationID == "" || e.CorrelationID != rec.Header().Get("X-Correlation-Id") {
			t.Errorf("%s %s: bad envelope %+v", tc.method, tc.path, e)
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s %s: security headers missing on error response", tc.method, tc.path)
		}
	}
}

func TestPanicIsRecoveredWithoutLeakingDetail(t *testing.T) {
	boom := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("secret internal detail: /var/lib/db password=hunter2")
	})
	rec := httptest.NewRecorder()
	httpx.Baseline(slog.New(slog.NewJSONHandler(io.Discard, nil)), boom).
		ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/x", nil))

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	body := rec.Body.String()
	for _, leak := range []string{"secret internal detail", "hunter2", "/var/lib", "goroutine", ".go:"} {
		if strings.Contains(body, leak) {
			t.Errorf("response leaks %q: %s", leak, body)
		}
	}
	var e httpx.Error
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil || e.Code != httpx.CodeInternal || e.CorrelationID == "" {
		t.Errorf("bad envelope: %q", body)
	}
}

func TestCorrelationIDsAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 200; i++ {
		rec := httptest.NewRecorder()
		testHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
		id := rec.Header().Get("X-Correlation-Id")
		if seen[id] {
			t.Fatalf("duplicate correlation id %q", id)
		}
		seen[id] = true
	}
}

func TestNewAppWiresAuditAndConfig(t *testing.T) {
	cfg := &config.Config{Env: config.EnvDev, Addr: ":8080"}
	log := slog.New(slog.NewJSONHandler(io.Discard, nil))
	app := newApp(cfg, nil, log)
	if app.Config != cfg || app.Audit == nil || app.Log != log {
		t.Fatalf("unexpected App wiring: %+v", app)
	}
}

func TestOpenDBFailsClosedOnUnreachableHost(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	dsn := config.Secret("postgres://serein_app:superlongpassword1234567890@127.0.0.1:1/serein?sslmode=disable")
	pool, err := openDB(ctx, dsn)
	if err == nil {
		pool.Close()
		t.Fatal("expected error for unreachable database")
	}
	if strings.Contains(err.Error(), "superlongpassword1234567890") {
		t.Errorf("error leaked database password: %v", err)
	}
}
