package crypto

import (
	"encoding/base64"
	"errors"
	"fmt"
)

// DecodeKey decodes base64 key material (standard or URL-safe alphabet, padded or not).
// Whitespace is not accepted.
func DecodeKey(s string) ([]byte, error) {
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("not valid base64")
}

// CheckKeyMaterial rejects key material that is too short or visibly not random: all one byte,
// arithmetic sequences (00 01 02 ...), short repeating patterns, very few distinct bytes, or
// printable text (a typed passphrase used as a key). It is a safety net against placeholders and
// typos, not a proof of randomness. The error never contains the key.
func CheckKeyMaterial(b []byte, minLen int) error {
	if len(b) < minLen {
		return fmt.Errorf("too short: %d bytes, need at least %d", len(b), minLen)
	}
	seen := [256]bool{}
	distinct := 0
	printable := true
	for _, c := range b {
		if !seen[c] {
			seen[c] = true
			distinct++
		}
		if c < 0x20 || c > 0x7e {
			printable = false
		}
	}
	if distinct < 12 {
		return errors.New("looks non-random: too few distinct bytes")
	}
	if printable {
		return errors.New("looks like typed text, not random bytes")
	}
	// arithmetic progression (covers "all identical" and 00 01 02 ...)
	step := b[1] - b[0]
	progression := true
	for i := 2; i < len(b); i++ {
		if b[i]-b[i-1] != step {
			progression = false
			break
		}
	}
	if progression {
		return errors.New("looks non-random: arithmetic sequence")
	}
	// short repeating pattern, period 1..8
	for p := 1; p <= 8 && p < len(b); p++ {
		repeats := true
		for i := p; i < len(b); i++ {
			if b[i] != b[i-p] {
				repeats = false
				break
			}
		}
		if repeats {
			return errors.New("looks non-random: repeating pattern")
		}
	}
	return nil
}
