package main

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func testHandler() http.Handler {
	return withBaseline(slog.New(slog.NewJSONHandler(io.Discard, nil)), newMux())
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
		var e apiError
		if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
			t.Fatalf("%s %s: not an error envelope: %q", tc.method, tc.path, rec.Body.String())
		}
		if e.Code != "not_found" || e.CorrelationID == "" || e.CorrelationID != rec.Header().Get("X-Correlation-Id") {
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
	withBaseline(slog.New(slog.NewJSONHandler(io.Discard, nil)), boom).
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
	var e apiError
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil || e.Code != "internal" || e.CorrelationID == "" {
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
