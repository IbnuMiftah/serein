package httpx

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

var wantHeaders = map[string]string{
	"Strict-Transport-Security": "max-age=63072000; includeSubDomains",
	"Content-Security-Policy":   "default-src 'none'; frame-ancestors 'none'",
	"X-Content-Type-Options":    "nosniff",
	"X-Frame-Options":           "DENY",
	"Referrer-Policy":           "no-referrer",
	"Cache-Control":             "no-store",
}

func discardLog() *slog.Logger {
	return slog.New(slog.NewJSONHandler(io.Discard, nil))
}

func TestWriteErrorAllCodesAndStatuses(t *testing.T) {
	cases := []struct {
		code   Code
		status int
	}{
		{CodeInvalidInput, http.StatusBadRequest},
		{CodeCaptchaFailed, http.StatusBadRequest},
		{CodeInvalidCredentials, http.StatusUnauthorized},
		{CodeUnauthenticated, http.StatusUnauthorized},
		{CodeMFARequired, http.StatusUnauthorized},
		{CodeInvalidMFACode, http.StatusUnauthorized},
		{CodeForbidden, http.StatusForbidden},
		{CodeSeparationOfDuties, http.StatusForbidden},
		{CodeMFAEnrollmentRequired, http.StatusForbidden},
		{CodeNotFound, http.StatusNotFound},
		{CodeConflict, http.StatusConflict},
		{CodePayloadTooLarge, http.StatusRequestEntityTooLarge},
		{CodeUnsupportedMediaType, http.StatusUnsupportedMediaType},
		{CodeTooManyAttempts, http.StatusTooManyRequests},
		{CodeRateLimited, http.StatusTooManyRequests},
		{CodeInternal, http.StatusInternalServerError},
	}

	// Ensure our table covers every entry in codeSpecs.
	if len(cases) != len(codeSpecs) {
		t.Fatalf("test table has %d codes, codeSpecs has %d", len(cases), len(codeSpecs))
	}

	for _, tc := range cases {
		t.Run(string(tc.code), func(t *testing.T) {
			rec := httptest.NewRecorder()
			h := Baseline(discardLog(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				WriteError(w, r, tc.code)
			}))
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/test", nil))

			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d", rec.Code, tc.status)
			}
			var got Error
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatalf("invalid error JSON %q: %v", rec.Body.String(), err)
			}
			if got.Code != tc.code {
				t.Errorf("code = %q, want %q", got.Code, tc.code)
			}
			if got.Message == "" {
				t.Error("message must not be empty")
			}
			if got.CorrelationID == "" || got.CorrelationID != rec.Header().Get("X-Correlation-Id") {
				t.Errorf("correlation_id = %q, header = %q", got.CorrelationID, rec.Header().Get("X-Correlation-Id"))
			}
		})
	}

	// Unknown code fails closed to 500 internal.
	rec := httptest.NewRecorder()
	Baseline(discardLog(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		WriteError(w, r, Code("made_up"), "leaked detail")
	})).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/test", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("unknown code status = %d, want 500", rec.Code)
	}
	var got Error
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got.Code != CodeInternal || strings.Contains(rec.Body.String(), "leaked detail") {
		t.Fatalf("unknown code envelope = %q", rec.Body.String())
	}
}

func TestWriteRateLimitErrorSetsRetryAfter(t *testing.T) {
	for _, code := range []Code{CodeRateLimited, CodeTooManyAttempts} {
		rec := httptest.NewRecorder()
		Baseline(discardLog(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			WriteRateLimitError(w, r, code, 42)
		})).ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/v1/auth/login", nil))

		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("%s: status = %d, want 429", code, rec.Code)
		}
		if got := rec.Header().Get("Retry-After"); got != "42" {
			t.Errorf("%s: Retry-After = %q, want 42", code, got)
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("invalid json: %v", err)
		}
		if body["code"] != string(code) {
			t.Errorf("code = %v, want %s", body["code"], code)
		}
		if body["retry_after_seconds"] != float64(42) {
			t.Errorf("retry_after_seconds = %v, want 42", body["retry_after_seconds"])
		}
	}
}

func TestLimitBodyAtAndOverLimit(t *testing.T) {
	type payload struct {
		Data string `json:"data"`
	}

	makeHandler := func(limit int64) http.Handler {
		return Chain(
			http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var p payload
				if err := DecodeJSON(w, r, &p); err != nil {
					return
				}
				WriteJSON(w, http.StatusOK, p)
			}),
			WithRecover(discardLog()),
			WithCorrelationID,
			WithSecurityHeaders,
			WithAccessLog(discardLog()),
			LimitBody(limit),
		)
	}

	// Exact limit (64 bytes) passes.
	exactBody := `{"data":"` + strings.Repeat("a", 64-len(`{"data":""}`)) + `"}`
	if len(exactBody) != 64 {
		t.Fatalf("exactBody len = %d", len(exactBody))
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(exactBody))
	req.Header.Set("Content-Type", "application/json")
	makeHandler(64).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("at limit status = %d, body = %s", rec.Code, rec.Body.String())
	}

	// Over limit (with Content-Length set) -> 413 payload_too_large JSON.
	overBody := exactBody + " "
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(overBody))
	req.Header.Set("Content-Type", "application/json")
	makeHandler(64).ServeHTTP(rec, req)
	assertPayloadTooLarge(t, rec)

	// Over limit with unknown Content-Length (-1, chunked) -> MaxBytesReader catches it -> 413 payload_too_large JSON.
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/x", io.NopCloser(strings.NewReader(overBody)))
	req.ContentLength = -1
	req.Header.Set("Content-Type", "application/json")
	makeHandler(64).ServeHTTP(rec, req)
	assertPayloadTooLarge(t, rec)

	// Default 64 KiB limit in Baseline: exact 64 KiB passes, 64 KiB + 1 fails.
	atDefault := `{"data":"` + strings.Repeat("b", int(DefaultMaxBodyBytes)-len(`{"data":""}`)) + `"}`
	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(atDefault))
	req.Header.Set("Content-Type", "application/json")
	Baseline(discardLog(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p payload
		if err := DecodeJSON(w, r, &p); err != nil {
			return
		}
		WriteJSON(w, http.StatusOK, map[string]string{"ok": "1"})
	})).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("at 64 KiB default limit status = %d, body = %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/x", strings.NewReader(atDefault+" "))
	req.Header.Set("Content-Type", "application/json")
	Baseline(discardLog(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var p payload
		_ = DecodeJSON(w, r, &p)
	})).ServeHTTP(rec, req)
	assertPayloadTooLarge(t, rec)
}

func assertPayloadTooLarge(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413; body = %s", rec.Code, rec.Body.String())
	}
	var e Error
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
		t.Fatalf("not JSON error envelope: %q", rec.Body.String())
	}
	if e.Code != CodePayloadTooLarge || e.CorrelationID == "" {
		t.Errorf("bad envelope: %+v", e)
	}
	for k, want := range wantHeaders {
		if got := rec.Header().Get(k); got != want {
			t.Errorf("header %s = %q, want %q", k, got, want)
		}
	}
}

func TestDecodeJSONStrictCases(t *testing.T) {
	type input struct {
		Email string `json:"email"`
	}

	nested := strings.Repeat("[", 12000) + strings.Repeat("]", 12000)

	cases := []struct {
		name        string
		contentType string
		body        string
		nilBody     bool
		wantStatus  int
		wantCode    Code
		wantErr     error
	}{
		{
			name:        "unknown_field",
			contentType: "application/json",
			body:        `{"email":"a@b.c","extra_secret_field":"evil"}`,
			wantStatus:  http.StatusBadRequest,
			wantCode:    CodeInvalidInput,
			wantErr:     ErrInvalidJSON,
		},
		{
			name:        "two_json_values",
			contentType: "application/json",
			body:        `{"email":"a@b.c"}{"email":"d@e.f"}`,
			wantStatus:  http.StatusBadRequest,
			wantCode:    CodeInvalidInput,
			wantErr:     ErrInvalidJSON,
		},
		{
			name:        "trailing_garbage",
			contentType: "application/json",
			body:        `{"email":"a@b.c"} trailing`,
			wantStatus:  http.StatusBadRequest,
			wantCode:    CodeInvalidInput,
			wantErr:     ErrInvalidJSON,
		},
		{
			name:        "wrong_content_type_text",
			contentType: "text/plain",
			body:        `{"email":"a@b.c"}`,
			wantStatus:  http.StatusUnsupportedMediaType,
			wantCode:    CodeUnsupportedMediaType,
			wantErr:     ErrUnsupportedMediaType,
		},
		{
			name:        "missing_content_type",
			contentType: "",
			body:        `{"email":"a@b.c"}`,
			wantStatus:  http.StatusUnsupportedMediaType,
			wantCode:    CodeUnsupportedMediaType,
			wantErr:     ErrUnsupportedMediaType,
		},
		{
			name:        "empty_body",
			contentType: "application/json",
			body:        "",
			wantStatus:  http.StatusBadRequest,
			wantCode:    CodeInvalidInput,
			wantErr:     ErrInvalidJSON,
		},
		{
			name:        "nil_body",
			contentType: "application/json",
			nilBody:     true,
			wantStatus:  http.StatusBadRequest,
			wantCode:    CodeInvalidInput,
			wantErr:     ErrInvalidJSON,
		},
		{
			name:        "1mib_junk_over_limit",
			contentType: "application/json",
			body:        strings.Repeat("X", 1<<20),
			wantStatus:  http.StatusRequestEntityTooLarge,
			wantCode:    CodePayloadTooLarge,
		},
		{
			name:        "deeply_nested_json",
			contentType: "application/json",
			body:        nested,
			wantStatus:  http.StatusBadRequest,
			wantCode:    CodeInvalidInput,
			wantErr:     ErrInvalidJSON,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotErr error
			h := Baseline(discardLog(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var in input
				gotErr = DecodeJSON(w, r, &in)
				if gotErr == nil {
					WriteJSON(w, http.StatusOK, in)
				}
			}))

			var req *http.Request
			if tc.nilBody {
				req = httptest.NewRequest(http.MethodPost, "/decode", nil)
				req.Body = nil
			} else {
				req = httptest.NewRequest(http.MethodPost, "/decode", strings.NewReader(tc.body))
			}
			if tc.contentType != "" {
				req.Header.Set("Content-Type", tc.contentType)
			}

			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body = %s", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if tc.wantErr != nil && !errors.Is(gotErr, tc.wantErr) {
				t.Errorf("err = %v, want %v", gotErr, tc.wantErr)
			}
			var e Error
			if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
				t.Fatalf("not JSON envelope: %q", rec.Body.String())
			}
			if e.Code != tc.wantCode || e.CorrelationID == "" {
				t.Errorf("bad envelope: %+v", e)
			}
			for _, leak := range []string{"extra_secret_field", "json:", "cannot unmarshal", "unknown field"} {
				if strings.Contains(rec.Body.String(), leak) {
					t.Errorf("response leaks decoder detail %q: %s", leak, rec.Body.String())
				}
			}
		})
	}

	// Valid JSON with charset parameter succeeds.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/decode", strings.NewReader(`{"email":"user@example.com"}`))
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	Baseline(discardLog(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in input
		if err := DecodeJSON(w, r, &in); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		WriteJSON(w, http.StatusOK, in)
	})).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid JSON status = %d, body = %s", rec.Code, rec.Body.String())
	}
}

func TestClientIP(t *testing.T) {
	cases := []struct {
		name       string
		remoteAddr string
		xff        []string
		want       string
	}{
		{
			name:       "public_remote_ignores_spoofed_xff",
			remoteAddr: "198.51.100.10:54321",
			xff:        []string{"127.0.0.1"},
			want:       "198.51.100.10",
		},
		{
			name:       "loopback_ipv4_trusts_last_xff",
			remoteAddr: "127.0.0.1:8080",
			xff:        []string{"1.2.3.4, 203.0.113.45"},
			want:       "203.0.113.45",
		},
		{
			name:       "loopback_ipv6_trusts_last_xff",
			remoteAddr: "[::1]:8080",
			xff:        []string{"2001:db8::42"},
			want:       "2001:db8::42",
		},
		{
			name:       "private_rfc1918_172_trusts_last_xff_across_multiple_headers",
			remoteAddr: "172.18.0.3:40122",
			xff:        []string{"198.51.100.1", "203.0.113.77"},
			want:       "203.0.113.77",
		},
		{
			name:       "private_ula_trusts_xff",
			remoteAddr: "[fd12:3456:789a::2]:5555",
			xff:        []string{"198.51.100.99"},
			want:       "198.51.100.99",
		},
		{
			name:       "ipv4_mapped_loopback_trusts_xff",
			remoteAddr: "[::ffff:127.0.0.1]:5000",
			xff:        []string{"203.0.113.5"},
			want:       "203.0.113.5",
		},
		{
			name:       "malformed_xff_falls_back_to_remote",
			remoteAddr: "10.0.0.5:9000",
			xff:        []string{"203.0.113.5, not-an-ip"},
			want:       "10.0.0.5",
		},
		{
			name:       "xff_with_port_rejected_falls_back_to_remote",
			remoteAddr: "192.168.1.10:9000",
			xff:        []string{"203.0.113.5:1234"},
			want:       "192.168.1.10",
		},
		{
			name:       "trailing_comma_xff_falls_back_to_remote",
			remoteAddr: "127.0.0.1:9000",
			xff:        []string{"203.0.113.5, "},
			want:       "127.0.0.1",
		},
		{
			name:       "no_xff_uses_remote",
			remoteAddr: "10.1.2.3:4444",
			want:       "10.1.2.3",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.RemoteAddr = tc.remoteAddr
			for _, v := range tc.xff {
				req.Header.Add("X-Forwarded-For", v)
			}
			got := ClientIP(req)
			want := netip.MustParseAddr(tc.want)
			if got != want {
				t.Errorf("ClientIP = %v, want %v", got, want)
			}
		})
	}

	// Malformed RemoteAddr returns invalid netip.Addr{}.
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "invalid"
	if got := ClientIP(req); got.IsValid() {
		t.Errorf("expected invalid Addr for bad RemoteAddr, got %v", got)
	}
}

func TestSecurityHeadersOn200_404_405_413_500(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /ok", func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /method-405", func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusMethodNotAllowed, Error{
			Code:          CodeNotFound,
			Message:       "Method not allowed.",
			CorrelationID: CorrelationID(r.Context()),
		})
	})
	mux.HandleFunc("POST /limit", func(w http.ResponseWriter, r *http.Request) {
		var dst map[string]any
		_ = DecodeJSON(w, r, &dst)
	})
	mux.HandleFunc("GET /panic", func(http.ResponseWriter, *http.Request) {
		panic("boom")
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		WriteError(w, r, CodeNotFound)
	})

	h := Baseline(discardLog(), mux)

	cases := []struct {
		name       string
		method     string
		target     string
		body       string
		wantStatus int
	}{
		{"200", http.MethodGet, "/ok", "", http.StatusOK},
		{"404", http.MethodGet, "/missing", "", http.StatusNotFound},
		{"405", http.MethodGet, "/method-405", "", http.StatusMethodNotAllowed},
		{"413", http.MethodPost, "/limit", strings.Repeat("a", int(DefaultMaxBodyBytes)+1), http.StatusRequestEntityTooLarge},
		{"500", http.MethodGet, "/panic", "", http.StatusInternalServerError},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			var req *http.Request
			if tc.body != "" {
				req = httptest.NewRequest(tc.method, tc.target, strings.NewReader(tc.body))
				req.Header.Set("Content-Type", "application/json")
			} else {
				req = httptest.NewRequest(tc.method, tc.target, nil)
			}
			h.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d; body = %s", rec.Code, tc.wantStatus, rec.Body.String())
			}
			for k, want := range wantHeaders {
				if got := rec.Header().Get(k); got != want {
					t.Errorf("header %s = %q, want %q", k, got, want)
				}
			}
			if rec.Header().Get("X-Correlation-Id") == "" {
				t.Error("missing X-Correlation-Id")
			}
		})
	}
}

func TestPanicRecoveryAndLogRedaction(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, nil))

	h := Baseline(log, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/panic" {
			panic("secret internal detail: /var/lib/db password=hunter2")
		}
		WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}))

	// 1. Panic recovers without leaking details in HTTP response, and logs 500 + correlation_id internally.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/panic", nil))
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	body := rec.Body.String()
	for _, leak := range []string{"secret internal detail", "hunter2", "/var/lib", "goroutine", ".go:"} {
		if strings.Contains(body, leak) {
			t.Errorf("response leaks %q: %s", leak, body)
		}
	}
	var e Error
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil || e.Code != CodeInternal || e.CorrelationID == "" || e.CorrelationID != rec.Header().Get("X-Correlation-Id") {
		t.Errorf("bad envelope: %q (header=%q)", body, rec.Header().Get("X-Correlation-Id"))
	}
	if !strings.Contains(buf.String(), `"status":500`) {
		t.Errorf("access log did not record status 500 on panic: %s", buf.String())
	}

	// 2. Access log redaction: Authorization, Cookie, and query token must NEVER appear in logs.
	buf.Reset()
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/v1/tasks?token=SECRET-QUERY", nil)
	req.RemoteAddr = "127.0.0.1:43210"
	req.Header.Set("Authorization", "Bearer SECRET-TOKEN")
	req.Header.Set("Cookie", "sid=SECRET-COOKIE")
	req.Header.Set("X-Forwarded-For", "203.0.113.88")
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	logged := buf.String()
	for _, forbidden := range []string{"SECRET-TOKEN", "SECRET-COOKIE", "SECRET-QUERY", "Authorization", "Cookie", "?token="} {
		if strings.Contains(logged, forbidden) {
			t.Errorf("access log leaked %q: %s", forbidden, logged)
		}
	}
	for _, required := range []string{`"path":"/v1/tasks"`, `"status":200`, `"client_ip":"203.0.113.88"`, `"correlation_id":"`} {
		if !strings.Contains(logged, required) {
			t.Errorf("access log missing %s: %s", required, logged)
		}
	}
}

func TestCorrelationIDsAreUnique(t *testing.T) {
	seen := map[string]bool{}
	h := Baseline(discardLog(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	}))
	for i := 0; i < 200; i++ {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
		id := rec.Header().Get("X-Correlation-Id")
		if id == "" || seen[id] {
			t.Fatalf("invalid or duplicate correlation id %q", id)
		}
		seen[id] = true
	}
}

func TestChainOrder(t *testing.T) {
	var order []string
	mw := func(name string) func(http.Handler) http.Handler {
		return func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				order = append(order, name+":before")
				next.ServeHTTP(w, r)
				order = append(order, name+":after")
			})
		}
	}
	h := Chain(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		order = append(order, "handler")
	}), mw("first"), mw("second"))

	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
	want := "first:before,second:before,handler,second:after,first:after"
	if got := strings.Join(order, ","); got != want {
		t.Errorf("Chain order = %q, want %q", got, want)
	}
}
