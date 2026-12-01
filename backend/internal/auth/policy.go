package auth

import (
	"context"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	defaultPolicyMinLen = 12
	defaultPolicyMaxLen = 128
	minPersonalInfoLen  = 4
)

// PolicyInput carries the candidate password and account identifiers used for context-specific checks.
type PolicyInput struct {
	Password    string
	Email       string
	DisplayName string
}

// Violation identifies a single password policy failure.
type Violation string

const (
	ViolationTooShort             Violation = "too_short"
	ViolationTooLong              Violation = "too_long"
	ViolationControlChars         Violation = "control_chars"
	ViolationContainsPersonalInfo Violation = "contains_personal_info"
	ViolationRepetitive           Violation = "repetitive"
	ViolationBreached             Violation = "breached"
)

// PasswordPolicy validates candidate passwords against Serein's security policy.
//
// Composition/complexity rules (requiring uppercase, digits, or symbols) are deliberately
// NOT enforced, following NIST SP 800-63B guidance: length (12+ Unicode code points) and
// breached-password screening provide stronger protection without pushing users toward
// predictable substitutions.
type PasswordPolicy struct {
	MinLen int // Default 12, counted in Unicode code points (runes).
	MaxLen int // Default 128, counted in Unicode code points (runes).
	Breach BreachChecker
}

// Check evaluates all policy rules and returns every violation found so the client can
// render a complete checklist. Breach checking runs only when all local checks pass to
// avoid unnecessary external lookups on already-invalid passwords. An unavailable breach
// checker does not return an error (fail-open or handled via FallbackChecker).
func (p *PasswordPolicy) Check(ctx context.Context, in PolicyInput) ([]Violation, error) {
	minLen := p.MinLen
	if minLen <= 0 {
		minLen = defaultPolicyMinLen
	}
	maxLen := p.MaxLen
	if maxLen <= 0 {
		maxLen = defaultPolicyMaxLen
	}

	var violations []Violation
	runes := []rune(in.Password)

	// Count Unicode code points (runes), not UTF-8 byte length.
	if len(runes) < minLen {
		violations = append(violations, ViolationTooShort)
	}
	if len(runes) > maxLen {
		violations = append(violations, ViolationTooLong)
	}

	for _, r := range runes {
		if unicode.IsControl(r) {
			violations = append(violations, ViolationControlChars)
			break
		}
	}

	if containsPersonalInfo(in.Password, in.Email, in.DisplayName) {
		violations = append(violations, ViolationContainsPersonalInfo)
	}

	if isRepetitive(in.Password) {
		violations = append(violations, ViolationRepetitive)
	}

	// Only query the breach checker when no local violations exist.
	if len(violations) == 0 && p.Breach != nil {
		count, err := p.Breach.Breached(ctx, in.Password)
		if err == nil && count > 0 {
			violations = append(violations, ViolationBreached)
		}
	}

	return violations, nil
}

func containsPersonalInfo(password, email, displayName string) bool {
	lowerPwd := strings.ToLower(password)

	if email = strings.TrimSpace(email); email != "" {
		if at := strings.IndexByte(email, '@'); at > 0 {
			local := strings.ToLower(email[:at])
			if utf8.RuneCountInString(local) >= minPersonalInfoLen && strings.Contains(lowerPwd, local) {
				return true
			}
		}
	}

	words := strings.FieldsFunc(displayName, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	for _, w := range words {
		lw := strings.ToLower(w)
		if utf8.RuneCountInString(lw) >= minPersonalInfoLen && strings.Contains(lowerPwd, lw) {
			return true
		}
	}

	return false
}

func isRepetitive(password string) bool {
	runes := []rune(strings.ToLower(password))
	n := len(runes)
	if n < 4 {
		return false
	}

	// Check for a single rune or short block of 1..4 runes repeated to fill the password.
	for blockLen := 1; blockLen <= 4 && blockLen < n; blockLen++ {
		repeated := true
		for i := blockLen; i < n; i++ {
			if runes[i] != runes[i%blockLen] {
				repeated = false
				break
			}
		}
		if repeated {
			return true
		}
	}

	return isSequentialRun(runes)
}

func isSequentialRun(runes []rune) bool {
	n := len(runes)
	if n < 4 {
		return false
	}

	// Direct ascending (+1) or descending (-1) Unicode code-point run (e.g. abcdefghijkl).
	if step := runes[1] - runes[0]; step == 1 || step == -1 {
		direct := true
		for i := 2; i < n; i++ {
			if runes[i]-runes[i-1] != step {
				direct = false
				break
			}
		}
		if direct {
			return true
		}
	}

	// Cyclic ASCII digit run (e.g. 123456789012, 987654321098).
	if isCyclicRun(runes, '0', '9', 10) {
		return true
	}

	// Cyclic ASCII letter run (e.g. xyzabcdefghij).
	return isCyclicRun(runes, 'a', 'z', 26)
}

func isCyclicRun(runes []rune, low, high, mod rune) bool {
	for _, r := range runes {
		if r < low || r > high {
			return false
		}
	}
	step := (runes[1] - runes[0] + mod) % mod
	if step != 1 && step != mod-1 {
		return false
	}
	for i := 2; i < len(runes); i++ {
		if (runes[i]-runes[i-1]+mod)%mod != step {
			return false
		}
	}
	return true
}
