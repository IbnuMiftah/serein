package audit

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"
)

// Redacted replaces any value that looks like a secret.
const Redacted = "[REDACTED]"

// MaxDetailsBytes bounds the JSON of one event's details.
const MaxDetailsBytes = 16 << 10

const maxDepth = 6

var (
	// keys whose VALUE is never stored
	sensitiveKey = regexp.MustCompile(`(?i)(password|passwd|passphrase|secret|token|authorization|cookie|api[_-]?key|private[_-]?key|otp|backup[_-]?code|mfa[_-]?code|(^|[_-])pin($|[_-]))`)
	// ...unless the key obviously names a count, type, id, time, length or hash rather than the secret itself
	safeKeySuffix = regexp.MustCompile(`(?i)(_count|_type|_id|_at|_len|_hash|_ttl|_ms)$`)

	jwtLike      = regexp.MustCompile(`^eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*$`)
	bearerLike   = regexp.MustCompile(`(?i)^bearer\s+\S+`)
	tokenShaped  = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`) // crypto.NewSessionToken: 32 random bytes, base64url
	privateBlock = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)
)

// scrubDetails returns a canonical JSON-compatible copy of details with secrets replaced, and the paths
// (key names only) that were redacted. Input of any type is normalised through JSON first.
func scrubDetails(details map[string]any) (map[string]any, []string, error) {
	if len(details) == 0 {
		return nil, nil, nil
	}
	raw, err := json.Marshal(details)
	if err != nil {
		return nil, nil, err
	}
	var canon map[string]any
	if err := json.Unmarshal(raw, &canon); err != nil {
		return nil, nil, err
	}
	var hits []string
	out := scrub(canon, 0, "", &hits).(map[string]any)
	sort.Strings(hits)
	return out, hits, nil
}

func scrub(v any, depth int, path string, hits *[]string) any {
	if depth > maxDepth {
		*hits = append(*hits, path+"(too deep)")
		return "[TRUNCATED]"
	}
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			p := join(path, k)
			if sensitiveKey.MatchString(k) && !safeKeySuffix.MatchString(k) {
				*hits = append(*hits, p)
				out[k] = Redacted
				continue
			}
			out[k] = scrub(val, depth+1, p, hits)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = scrub(val, depth+1, path+"[]", hits)
		}
		return out
	case string:
		if jwtLike.MatchString(x) || bearerLike.MatchString(x) || tokenShaped.MatchString(x) || privateBlock.MatchString(x) {
			*hits = append(*hits, path+"(value)")
			return Redacted
		}
		return x
	default:
		return v
	}
}

func join(path, k string) string {
	if path == "" {
		return k
	}
	return path + "." + k
}

// truncate cuts s to at most n bytes without splitting a UTF-8 character.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && (s[cut]&0xC0) == 0x80 {
		cut--
	}
	return strings.ToValidUTF8(s[:cut], "")
}

// sanitizeText makes attacker-controlled free text safe to store: invalid UTF-8 becomes U+FFFD and control
// characters (including NUL, which PostgreSQL text rejects, and CR/LF used for log forging) are dropped.
// Without this, a request with a NUL byte in its User-Agent would make the audit INSERT fail.
func sanitizeText(s string, max int) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return -1
		}
		return r
	}, s)
	return truncate(s, max)
}
