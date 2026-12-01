package auth

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	// HCaptchaTestSecret is the official hCaptcha integration test secret key
	// (https://docs.hcaptcha.com/#integration-testing-test-keys). It must only be
	// accepted offline in dev mode (AllowTestSecret = true); staging/prod must fail closed.
	HCaptchaTestSecret = "0x0000000000000000000000000000000000000000"

	defaultHCaptchaVerifyURL = "https://api.hcaptcha.com/siteverify"
	defaultHCaptchaTimeout   = 3 * time.Second
	maxHCaptchaBodyBytes     = 64 << 10
	defaultCaptchaReplayTTL  = 10 * time.Minute
	maxCaptchaSeenEntries    = 10000
)

// ErrCaptchaFailed is returned when CAPTCHA verification fails (missing, invalid, or replayed token).
var ErrCaptchaFailed = errors.New("auth: captcha verification failed")

// CaptchaVerifier verifies an anti-bot challenge token for the caller's IP address.
type CaptchaVerifier interface {
	Verify(ctx context.Context, token string, ip netip.Addr) error
}

// HCaptchaConfig configures HCaptchaVerifier.
type HCaptchaConfig struct {
	Secret          string
	VerifyURL       string
	Client          *http.Client
	Timeout         time.Duration
	ReplayTTL       time.Duration
	Clock           Clock
	AllowTestSecret bool
}

// HCaptchaVerifier verifies tokens against hCaptcha's /siteverify API and rejects replayed tokens.
type HCaptchaVerifier struct {
	secret          string
	verifyURL       string
	rawVerifyURLSet bool
	client          *http.Client
	timeout         time.Duration
	replayTTL       time.Duration
	clock           Clock
	allowTestSecret bool

	mu   sync.Mutex
	seen map[[32]byte]time.Time
}

// NewHCaptchaVerifier constructs an HCaptchaVerifier with safe defaults.
func NewHCaptchaVerifier(cfg HCaptchaConfig) *HCaptchaVerifier {
	verifyURL := strings.TrimSpace(cfg.VerifyURL)
	rawSet := verifyURL != ""
	if !rawSet {
		verifyURL = defaultHCaptchaVerifyURL
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{}
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultHCaptchaTimeout
	}
	replayTTL := cfg.ReplayTTL
	if replayTTL <= 0 {
		replayTTL = defaultCaptchaReplayTTL
	}
	clk := cfg.Clock
	if clk == nil {
		clk = SystemClock{}
	}
	return &HCaptchaVerifier{
		secret:          strings.TrimSpace(cfg.Secret),
		verifyURL:       verifyURL,
		rawVerifyURLSet: rawSet,
		client:          client,
		timeout:         timeout,
		replayTTL:       replayTTL,
		clock:           clk,
		allowTestSecret: cfg.AllowTestSecret,
		seen:            make(map[[32]byte]time.Time),
	}
}

// Verify checks that token is non-empty, has not already been seen within ReplayTTL, and
// (unless running in dev test mode without a custom VerifyURL) passes hCaptcha /siteverify.
func (v *HCaptchaVerifier) Verify(ctx context.Context, token string, ip netip.Addr) error {
	if strings.TrimSpace(token) == "" {
		return ErrCaptchaFailed
	}

	if !v.markSeenOrRejectReplay(token) {
		return ErrCaptchaFailed
	}

	// Dev test mode: when explicitly permitted (SEREIN_ENV=dev) with the official hCaptcha test
	// secret and no custom VerifyURL, skip the outbound network call while keeping replay checks active.
	if !v.rawVerifyURLSet && v.allowTestSecret && v.secret == HCaptchaTestSecret {
		return nil
	}

	if v.secret == "" {
		return ErrCaptchaFailed
	}

	form := url.Values{}
	form.Set("secret", v.secret)
	form.Set("response", token)
	if ip.IsValid() {
		form.Set("remoteip", ip.Unmap().String())
	}

	reqCtx, cancel := context.WithTimeout(ctx, v.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, v.verifyURL, strings.NewReader(form.Encode()))
	if err != nil {
		return ErrCaptchaFailed
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := v.client.Do(req)
	if err != nil {
		return ErrCaptchaFailed
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return ErrCaptchaFailed
	}

	var parsed struct {
		Success bool `json:"success"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxHCaptchaBodyBytes)).Decode(&parsed); err != nil {
		return ErrCaptchaFailed
	}
	if !parsed.Success {
		return ErrCaptchaFailed
	}
	return nil
}

func (v *HCaptchaVerifier) markSeenOrRejectReplay(token string) bool {
	sum := sha256.Sum256([]byte(token))
	now := v.clock.Now().UTC()

	v.mu.Lock()
	defer v.mu.Unlock()

	for k, exp := range v.seen {
		if !now.Before(exp) {
			delete(v.seen, k)
		}
	}
	if exp, exists := v.seen[sum]; exists && now.Before(exp) {
		return false
	}
	if len(v.seen) >= maxCaptchaSeenEntries {
		// Evict earliest-expiring entry to keep memory bounded.
		var oldestKey [32]byte
		var oldestExp time.Time
		first := true
		for k, exp := range v.seen {
			if first || exp.Before(oldestExp) {
				oldestKey = k
				oldestExp = exp
				first = false
			}
		}
		if !first {
			delete(v.seen, oldestKey)
		}
	}
	v.seen[sum] = now.Add(v.replayTTL)
	return true
}
