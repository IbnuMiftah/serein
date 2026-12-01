package mfa

import (
	"crypto/hmac"
	"crypto/rand"
	// SHA-1 is the standard HMAC digest for RFC 6238 / Google Authenticator TOTP compatibility.
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"

	"serein/backend/internal/crypto"
)

const (
	totpSecretBytes = 20 // 160-bit shared secret (RFC 4226 / RFC 6238)
	totpPeriodSec   = 30
	totpDigits      = 6
	totpDefaultSkew = 1 // ±1 time step (±30s)
)

var base32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// GenerateSecret creates a 160-bit CSPRNG TOTP secret and its unpadded Base32 encoding.
func GenerateSecret() (raw []byte, b32 string, err error) {
	raw = make([]byte, totpSecretBytes)
	if _, err = rand.Read(raw); err != nil {
		return nil, "", fmt.Errorf("mfa: generating totp secret: %w", err)
	}
	return raw, base32NoPad.EncodeToString(raw), nil
}

// BuildOTPAuthURI formats a standard otpauth://totp/ URI for authenticator QR codes.
func BuildOTPAuthURI(issuer, accountEmail, base32Secret string) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(accountEmail)
	q := url.Values{}
	q.Set("secret", base32Secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprintf("%d", totpDigits))
	q.Set("period", fmt.Sprintf("%d", totpPeriodSec))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// ComputeTOTP computes an RFC 6238 HMAC-SHA1 TOTP code for time t, period seconds, and digits (6 or 8).
func ComputeTOTP(secret []byte, t time.Time, period int64, digits int) (code string, step int64) {
	if period <= 0 {
		period = totpPeriodSec
	}
	if digits <= 0 {
		digits = totpDigits
	}
	step = t.Unix() / period
	return computeHOTP(secret, uint64(step), digits), step
}

func computeHOTP(secret []byte, counter uint64, digits int) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)

	mac := hmac.New(sha1.New, secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	binCode := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])

	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, binCode%mod)
}

// VerifyTOTPWindow validates a 6-digit TOTP code within [step-skew, step+skew] using constant-time comparison.
func VerifyTOTPWindow(secret []byte, code string, now time.Time, skew int64) (matchedStep int64, ok bool) {
	code = strings.TrimSpace(code)
	if len(code) != totpDigits {
		return 0, false
	}
	for i := 0; i < len(code); i++ {
		if code[i] < '0' || code[i] > '9' {
			return 0, false
		}
	}
	if skew < 0 {
		skew = 0
	}

	baseStep := now.Unix() / totpPeriodSec
	codeBytes := []byte(code)

	for delta := -skew; delta <= skew; delta++ {
		step := baseStep + delta
		if step < 0 {
			continue
		}
		expected := []byte(computeHOTP(secret, uint64(step), totpDigits))
		if crypto.Equal(codeBytes, expected) {
			return step, true
		}
	}
	return 0, false
}
