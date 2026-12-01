package auth

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

const (
	// Known HIBP test vector: SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8.
	knownTestPassword = "password"
	knownTestHash     = "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"
	knownTestPrefix   = "5BAA6"
	knownTestSuffix   = "1E4C9B93F3F0682250B6CF8331B7EE68FD8"
)

func TestHIBPCheckerKAnonymityAndParsing(t *testing.T) {
	var (
		gotPath      string
		gotRawQuery  string
		gotPadding   string
		gotUserAgent string
		leakedInReq  bool
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotRawQuery = r.URL.RawQuery
		gotPadding = r.Header.Get("Add-Padding")
		gotUserAgent = r.Header.Get("User-Agent")

		// Assert password, full hash, and 35-char suffix never appear anywhere in URL or headers.
		checkLeak := func(s string) {
			up := strings.ToUpper(s)
			if strings.Contains(strings.ToLower(s), knownTestPassword) ||
				strings.Contains(up, knownTestHash) ||
				strings.Contains(up, knownTestSuffix) {
				leakedInReq = true
			}
		}
		checkLeak(r.RequestURI)
		for k, vals := range r.Header {
			checkLeak(k)
			for _, v := range vals {
				checkLeak(v)
			}
		}

		// Mix CRLF, malformed lines, padding (count 0), and a real hit.
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(
			"MALFORMED_LINE_WITHOUT_COLON\r\n" +
				"SHORT:123\r\n" +
				"00000000000000000000000000000000000:notanumber\r\n" +
				"00000000000000000000000000000000001:-5\r\n" +
				"00000000000000000000000000000000002:0\r\n" +
				knownTestSuffix + ":9545824\r\n",
		))
	}))
	defer srv.Close()

	checker := &HIBPChecker{
		BaseURL: srv.URL,
		Client:  srv.Client(),
		Timeout: 2 * time.Second,
	}

	count, err := checker.Breached(context.Background(), knownTestPassword)
	if err != nil {
		t.Fatalf("Breached returned unexpected error: %v", err)
	}
	if count != 9545824 {
		t.Fatalf("count = %d, want 9545824", count)
	}
	if gotPath != "/range/"+knownTestPrefix {
		t.Fatalf("request path = %q, want %q", gotPath, "/range/"+knownTestPrefix)
	}
	if gotRawQuery != "" {
		t.Fatalf("unexpected query string %q", gotRawQuery)
	}
	if gotPadding != "true" {
		t.Fatalf("Add-Padding header = %q, want %q", gotPadding, "true")
	}
	if gotUserAgent != hibpUserAgent {
		t.Fatalf("User-Agent = %q, want %q", gotUserAgent, hibpUserAgent)
	}
	if leakedInReq {
		t.Fatalf("password, full hash, or 35-char suffix leaked into HIBP request")
	}
}

func TestHIBPCheckerIgnoresPaddedZeroCount(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		// Padding entry matching our suffix with count 0 must be ignored.
		_, _ = w.Write([]byte(knownTestSuffix + ":0\r\n"))
	}))
	defer srv.Close()

	checker := &HIBPChecker{BaseURL: srv.URL, Client: srv.Client()}
	count, err := checker.Breached(context.Background(), knownTestPassword)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if count != 0 {
		t.Fatalf("padded zero-count entry returned count=%d, want 0", count)
	}
}

func TestHIBPCheckerCapsBodyAt1MiB(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		// Write > 1 MiB of non-matching lines before the matching suffix.
		filler := strings.Repeat("00000000000000000000000000000000000:1\n", (maxHIBPBodyBytes/38)+100)
		_, _ = w.Write([]byte(filler))
		_, _ = w.Write([]byte(knownTestSuffix + ":99\n"))
	}))
	defer srv.Close()

	checker := &HIBPChecker{BaseURL: srv.URL, Client: srv.Client(), Timeout: 2 * time.Second}
	count, err := checker.Breached(context.Background(), knownTestPassword)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if count != 0 {
		t.Fatalf("expected suffix beyond 1 MiB cap to be ignored, got count=%d", count)
	}
}

func TestFallbackCheckerOnHTTP500AndTimeout(t *testing.T) {
	cases := []struct {
		name    string
		handler http.HandlerFunc
		timeout time.Duration
	}{
		{
			name: "http_500",
			handler: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusInternalServerError)
			},
			timeout: time.Second,
		},
		{
			name: "timeout",
			handler: func(w http.ResponseWriter, r *http.Request) {
				select {
				case <-r.Context().Done():
				case <-time.After(500 * time.Millisecond):
				}
			},
			timeout: 50 * time.Millisecond,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(tc.handler)
			defer srv.Close()

			var logBuf bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logBuf, nil))

			fc := &FallbackChecker{
				Primary: &HIBPChecker{
					BaseURL: srv.URL,
					Client:  srv.Client(),
					Timeout: tc.timeout,
				},
				Fallback: NewOfflineChecker(),
				Log:      logger,
			}

			// "password1234" is in commonpasswords.txt; fallback must catch it with err == nil.
			count, err := fc.Breached(context.Background(), "password1234")
			if err != nil {
				t.Fatalf("FallbackChecker returned primary error: %v", err)
			}
			if count != 1 {
				t.Fatalf("FallbackChecker count = %d, want 1 from offline list", count)
			}

			logOut := logBuf.String()
			if logOut == "" {
				t.Fatalf("expected a warning log on primary failure")
			}
			if strings.Contains(strings.ToLower(logOut), "password1234") {
				t.Fatalf("warning log leaked password data: %q", logOut)
			}
		})
	}
}

func TestOfflineCheckerCountsAndMatching(t *testing.T) {
	oc := NewOfflineChecker()

	total := len(oc.entries)
	if total < 600 {
		t.Fatalf("commonpasswords.txt has %d unique entries, want >= 600", total)
	}
	longCount := 0
	for w := range oc.entries {
		if utf8.RuneCountInString(w) >= 12 {
			longCount++
		}
	}
	if longCount < 300 {
		t.Fatalf("commonpasswords.txt has %d entries with >= 12 chars, want >= 300", longCount)
	}

	// Case-insensitive and trimmed matching.
	for _, hit := range []string{"password1234", "  Password1234  ", "QWERTYUIOP12", "ILoveYou1234"} {
		cnt, err := oc.Breached(context.Background(), hit)
		if err != nil || cnt != 1 {
			t.Fatalf("OfflineChecker.Breached(%q) = (%d, %v), want (1, nil)", hit, cnt, err)
		}
	}

	cnt, err := oc.Breached(context.Background(), "velvet-compass-orchard-seven-9381")
	if err != nil || cnt != 0 {
		t.Fatalf("OfflineChecker.Breached(unique) = (%d, %v), want (0, nil)", cnt, err)
	}
}
