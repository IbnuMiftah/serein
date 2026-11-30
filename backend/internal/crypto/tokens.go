package crypto

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// RandomToken returns n random bytes (at least 16) as unpadded URL-safe base64.
// 32 bytes gives a 43-character token with 256 bits of entropy.
func RandomToken(n int) (string, error) {
	if n < 16 || n > 1024 {
		return "", errors.New("crypto: token size must be between 16 and 1024 bytes")
	}
	return base64.RawURLEncoding.EncodeToString(randomBytes(n)), nil
}

// NewSessionToken is a 256-bit random token (refresh tokens, mfa/reset/unlock tokens).
func NewSessionToken() (string, error) { return RandomToken(32) }

// NumericCode returns a uniformly random decimal code of the given length (4 to 10), zero padded.
// It uses rejection-free big.Int sampling, so there is no modulo bias.
func NumericCode(digits int) (string, error) {
	if digits < 4 || digits > 10 {
		return "", errors.New("crypto: code length must be between 4 and 10 digits")
	}
	max := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(digits)), nil)
	n, err := rand.Int(rand.Reader, max)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%0*d", digits, n), nil
}

// crockford is Crockford's base32 alphabet: no I, L, O or U, so printed codes are hard to misread.
const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// BackupCode returns a one-time MFA backup code such as "7K3QX-9M2VD" (10 characters, 50 bits).
// 256 is divisible by 32, so masking a random byte is unbiased.
func BackupCode() (string, error) {
	b := randomBytes(10)
	var sb strings.Builder
	for i, c := range b {
		if i == 5 {
			sb.WriteByte('-')
		}
		sb.WriteByte(crockford[c&31])
	}
	return sb.String(), nil
}

// NormalizeBackupCode canonicalises user input before hashing: upper case, separators removed, and the
// Crockford look-alike rules (O->0, I/L->1).
func NormalizeBackupCode(s string) string {
	var sb strings.Builder
	for _, r := range strings.ToUpper(s) {
		switch r {
		case '-', ' ':
			continue
		case 'O':
			r = '0'
		case 'I', 'L':
			r = '1'
		}
		sb.WriteRune(r)
	}
	return sb.String()
}
