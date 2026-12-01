package auth

import (
	"bufio"
	"context"

	// SHA-1 is required by the Have I Been Pwned k-anonymity range API protocol;
	// it is never used for password storage.
	"crypto/sha1"
	_ "embed"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	defaultHIBPBaseURL = "https://api.pwnedpasswords.com"
	defaultHIBPTimeout = 2 * time.Second
	hibpUserAgent      = "serein-course-project"
	// Cap HIBP range responses at 1 MiB to bound memory and read time against oversized responses.
	maxHIBPBodyBytes = 1 << 20
)

//go:embed commonpasswords.txt
var commonPasswordsFile string

// BreachChecker checks whether a password appears in known credential breaches.
type BreachChecker interface {
	Breached(ctx context.Context, password string) (count int, err error)
}

// HIBPChecker queries the Have I Been Pwned k-anonymity range API.
// Only the first 5 hex characters of the password's SHA-1 digest are ever transmitted;
// the password, full hash, and 35-character suffix never leave the process.
type HIBPChecker struct {
	BaseURL string
	Client  *http.Client
	Timeout time.Duration
}

// Breached returns the breach occurrence count reported by HIBP, or 0 if not found.
func (c *HIBPChecker) Breached(ctx context.Context, password string) (int, error) {
	sum := sha1.Sum([]byte(password))
	hexHash := strings.ToUpper(hex.EncodeToString(sum[:]))
	prefix := hexHash[:5]
	suffix := hexHash[5:]

	baseURL := strings.TrimRight(c.BaseURL, "/")
	if baseURL == "" {
		baseURL = defaultHIBPBaseURL
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = defaultHIBPTimeout
	}

	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, baseURL+"/range/"+prefix, nil)
	if err != nil {
		return 0, fmt.Errorf("auth: building hibp request: %w", err)
	}
	// Add-Padding requests constant-size padded responses so an observer cannot infer
	// which prefix bucket was queried from response length.
	req.Header.Set("Add-Padding", "true")
	req.Header.Set("User-Agent", hibpUserAgent)

	client := c.Client
	if client == nil {
		client = &http.Client{}
	}

	resp, err := client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("auth: hibp request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("auth: hibp returned status %d", resp.StatusCode)
	}

	scanner := bufio.NewScanner(io.LimitReader(resp.Body, maxHIBPBodyBytes))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		cand, countStr, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		cand = strings.ToUpper(strings.TrimSpace(cand))
		countStr = strings.TrimSpace(countStr)
		if len(cand) != 35 {
			continue
		}
		cnt, err := strconv.Atoi(countStr)
		// Ignore malformed counts, negative values, and HIBP padding entries (count == 0).
		if err != nil || cnt <= 0 {
			continue
		}
		if cand == suffix {
			return cnt, nil
		}
	}
	if err := scanner.Err(); err != nil {
		return 0, fmt.Errorf("auth: reading hibp response: %w", err)
	}
	return 0, nil
}

// OfflineChecker checks passwords against an embedded list of common breached passwords.
type OfflineChecker struct {
	entries map[string]struct{}
}

// NewOfflineChecker loads the embedded commonpasswords.txt word list into memory.
func NewOfflineChecker() *OfflineChecker {
	lines := strings.Split(commonPasswordsFile, "\n")
	entries := make(map[string]struct{}, len(lines))
	for _, line := range lines {
		w := strings.ToLower(strings.TrimSpace(line))
		if w == "" {
			continue
		}
		entries[w] = struct{}{}
	}
	return &OfflineChecker{entries: entries}
}

// Breached returns 1 if password (trimmed, case-insensitive) is in the embedded list, else 0.
func (c *OfflineChecker) Breached(_ context.Context, password string) (int, error) {
	key := strings.ToLower(strings.TrimSpace(password))
	if key == "" {
		return 0, nil
	}
	if _, ok := c.entries[key]; ok {
		return 1, nil
	}
	return 0, nil
}

// FallbackChecker queries Primary and falls back to Fallback on any error without
// returning Primary's error to callers.
type FallbackChecker struct {
	Primary  BreachChecker
	Fallback BreachChecker
	Log      *slog.Logger
}

// Breached checks Primary first; on any error it logs a single secret-free warning and queries Fallback.
func (c *FallbackChecker) Breached(ctx context.Context, password string) (int, error) {
	if c.Primary != nil {
		count, err := c.Primary.Breached(ctx, password)
		if err == nil {
			return count, nil
		}
		if c.Log != nil {
			c.Log.WarnContext(ctx, "breach check primary failed; falling back to offline list", "error", err.Error())
		}
	}
	if c.Fallback != nil {
		return c.Fallback.Breached(ctx, password)
	}
	return 0, nil
}
