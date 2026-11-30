package crypto

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"log/slog"
)

// Purpose separates the keys used for different kinds of secret. A hash computed for one purpose can never
// be confused with, or substituted for, another.
type Purpose string

const (
	PurposeRefreshToken  Purpose = "refresh-token"
	PurposeVerifyCode    Purpose = "verify-code"
	PurposeResetToken    Purpose = "reset-token"
	PurposeUnlockToken   Purpose = "unlock-token"
	PurposeBackupCode    Purpose = "backup-code"
	PurposeLoginThrottle Purpose = "login-throttle"
)

var allPurposes = []Purpose{PurposeRefreshToken, PurposeVerifyCode, PurposeResetToken, PurposeUnlockToken, PurposeBackupCode, PurposeLoginThrottle}

// ErrUnknownPurpose is returned when Sum is called with a purpose that is not registered.
var ErrUnknownPurpose = errors.New("crypto: unknown hash purpose")

// Hasher computes keyed HMAC-SHA-256 digests (32 bytes, matching the bytea(32) database columns).
// Plain SHA-256 would let anyone with a database copy brute-force 6-digit codes; with a server-side key
// they cannot. The master key is expanded with HKDF into one key per Purpose.
type Hasher struct {
	keys map[Purpose][]byte
}

// NewHasher derives the per-purpose keys from master (at least 32 bytes of random material).
func NewHasher(master []byte) (*Hasher, error) {
	if err := CheckKeyMaterial(master, KeySize); err != nil {
		return nil, errors.New("crypto: hmac master key rejected: " + err.Error())
	}
	h := &Hasher{keys: make(map[Purpose][]byte, len(allPurposes))}
	for _, p := range allPurposes {
		k, err := hkdf.Key(sha256.New, master, nil, "serein/v1/hmac/"+string(p), KeySize)
		if err != nil {
			return nil, err
		}
		h.keys[p] = k
	}
	return h, nil
}

func hmacSHA256(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

// Sum returns the 32-byte digest of data under the key for purpose p.
func (h *Hasher) Sum(p Purpose, data []byte) ([]byte, error) {
	k, ok := h.keys[p]
	if !ok {
		return nil, ErrUnknownPurpose
	}
	return hmacSHA256(k, data), nil
}

// SumString is Sum for string input.
func (h *Hasher) SumString(p Purpose, s string) ([]byte, error) { return h.Sum(p, []byte(s)) }

// Equal compares two byte slices in constant time (length differences are not secret).
func Equal(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }

func (h *Hasher) String() string       { return "Hasher{purposes=6}" }
func (h *Hasher) GoString() string     { return h.String() }
func (h *Hasher) LogValue() slog.Value { return slog.StringValue(h.String()) }
