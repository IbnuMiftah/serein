package auth

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestHCaptchaVerifierSuccessAndReplayRejected(t *testing.T) {
	clk := NewFakeClock(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))

	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/x-www-form-urlencoded" {
			t.Errorf("Content-Type = %q", ct)
		}
		raw, _ := io.ReadAll(r.Body)
		vals, err := url.ParseQuery(string(raw))
		if err != nil {
			t.Fatalf("ParseQuery: %v", err)
		}
		if vals.Get("secret") != "test-secret" || vals.Get("response") != "tok-1" || vals.Get("remoteip") != "203.0.113.10" {
			t.Errorf("unexpected form values: %v", vals)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"success":true}`))
	}))
	defer srv.Close()

	v := NewHCaptchaVerifier(HCaptchaConfig{
		Secret:    "test-secret",
		VerifyURL: srv.URL,
		Clock:     clk,
		ReplayTTL: 5 * time.Minute,
	})

	ip := netip.MustParseAddr("203.0.113.10")
	if err := v.Verify(context.Background(), "tok-1", ip); err != nil {
		t.Fatalf("first Verify failed: %v", err)
	}
	if calls != 1 {
		t.Fatalf("calls = %d, want 1", calls)
	}

	// Replaying the same token before TTL must fail without calling hCaptcha again.
	err := v.Verify(context.Background(), "tok-1", ip)
	if !errors.Is(err, ErrCaptchaFailed) {
		t.Fatalf("replay err = %v, want ErrCaptchaFailed", err)
	}
	if calls != 1 {
		t.Fatalf("replay triggered outbound call: calls = %d", calls)
	}

	// After TTL elapses, the replay window expires.
	clk.Advance(5*time.Minute + time.Second)
	if err := v.Verify(context.Background(), "tok-1", ip); err != nil {
		t.Fatalf("Verify after TTL failed: %v", err)
	}
}

func TestHCaptchaVerifierFailures(t *testing.T) {
	clk := NewFakeClock(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC))

	// Missing / whitespace token.
	v := NewHCaptchaVerifier(HCaptchaConfig{
		Secret:          HCaptchaTestSecret,
		AllowTestSecret: true,
		Clock:           clk,
	})
	for _, tok := range []string{"", "   ", "\t\n"} {
		if err := v.Verify(context.Background(), tok, netip.Addr{}); !errors.Is(err, ErrCaptchaFailed) {
			t.Errorf("empty token %q: got %v, want ErrCaptchaFailed", tok, err)
		}
	}

	// Dev test mode accepts a valid token once, then rejects replay.
	if err := v.Verify(context.Background(), "dev-tok", netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatalf("dev mode Verify failed: %v", err)
	}
	if err := v.Verify(context.Background(), "dev-tok", netip.MustParseAddr("127.0.0.1")); !errors.Is(err, ErrCaptchaFailed) {
		t.Fatalf("dev mode replay = %v, want ErrCaptchaFailed", err)
	}

	// Missing secret fails closed.
	vNoSecret := NewHCaptchaVerifier(HCaptchaConfig{Clock: clk})
	if err := vNoSecret.Verify(context.Background(), "tok-x", netip.Addr{}); !errors.Is(err, ErrCaptchaFailed) {
		t.Fatalf("missing secret = %v, want ErrCaptchaFailed", err)
	}

	// Server returns success:false, non-200, oversized body, or timeout.
	cases := []struct {
		name    string
		handler http.HandlerFunc
		timeout time.Duration
	}{
		{
			name: "success_false",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(`{"success":false}`))
			},
		},
		{
			name: "status_500",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
			},
		},
		{
			name: "oversized_body",
			handler: func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write([]byte(`{"padding":"` + strings.Repeat("a", maxHCaptchaBodyBytes+100) + `","success":true}`))
			},
		},
		{
			name:    "timeout",
			timeout: 30 * time.Millisecond,
			handler: func(w http.ResponseWriter, r *http.Request) {
				time.Sleep(150 * time.Millisecond)
				_, _ = w.Write([]byte(`{"success":true}`))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()
			vc := NewHCaptchaVerifier(HCaptchaConfig{
				Secret:    "s",
				VerifyURL: srv.URL,
				Timeout:   tc.timeout,
				Clock:     clk,
			})
			if err := vc.Verify(context.Background(), "tok-"+tc.name, netip.Addr{}); !errors.Is(err, ErrCaptchaFailed) {
				t.Fatalf("%s: got %v, want ErrCaptchaFailed", tc.name, err)
			}
		})
	}
}
