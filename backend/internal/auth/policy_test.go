package auth

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
)

type stubBreachChecker struct {
	count int
	err   error
	calls int
}

func (s *stubBreachChecker) Breached(_ context.Context, _ string) (int, error) {
	s.calls++
	return s.count, s.err
}

func TestPasswordPolicyLengthBoundariesAndUnicode(t *testing.T) {
	ctx := context.Background()
	policy := &PasswordPolicy{MinLen: 12, MaxLen: 128}

	cases := []struct {
		name     string
		password string
		want     []Violation
	}{
		{"11_ascii_too_short", "aB3dE6gH9jK", []Violation{ViolationTooShort}},
		{"12_ascii_ok", "aB3dE6gH9jKm", nil},
		{"128_ascii_ok", strings.Repeat("k9m2p5x8", 16), nil},
		{"129_ascii_too_long", strings.Repeat("k9m2p5x8", 16) + "z", []Violation{ViolationTooLong}},
		// 12 distinct 2-byte UTF-8 runes = 12 runes, 24 bytes (must pass; catches byte-counting bugs).
		{"12_multibyte_runes_ok", "éàüöçñîôûêëï", nil},
		// 11 distinct 2-byte UTF-8 runes = 11 runes, 22 bytes (must fail TooShort; catches byte-counting bugs).
		{"11_multibyte_runes_too_short", "éàüöçñîôûêë", []Violation{ViolationTooShort}},
		// 12 identical é is 12 runes (passes length) but triggers ViolationRepetitive.
		{"12_identical_e_acute_length_ok_but_repetitive", strings.Repeat("é", 12), []Violation{ViolationRepetitive}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := policy.Check(ctx, PolicyInput{Password: tc.password})
			if err != nil {
				t.Fatalf("Check returned unexpected error: %v", err)
			}
			if !slices.Equal(got, tc.want) {
				t.Fatalf("Check(%q) = %v, want %v", tc.password, got, tc.want)
			}
		})
	}
}

func TestPasswordPolicyControlChars(t *testing.T) {
	ctx := context.Background()
	policy := &PasswordPolicy{}

	cases := []struct {
		name string
		pwd  string
	}{
		{"nul", "correct-horse\x00staple"},
		{"newline", "correct-horse\nstaple"},
		{"carriage_return", "correct-horse\rstaple"},
		{"tab", "correct-horse\tstaple"},
		{"escape", "correct-horse\x1bstaple"},
		{"del", "correct-horse\x7fstaple"},
		{"c1_control", "correct-horse\u0085staple"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := policy.Check(ctx, PolicyInput{Password: tc.pwd})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !slices.Contains(got, ViolationControlChars) {
				t.Fatalf("expected ViolationControlChars, got %v", got)
			}
		})
	}
}

func TestPasswordPolicyPersonalInfo(t *testing.T) {
	ctx := context.Background()
	policy := &PasswordPolicy{}

	cases := []struct {
		name     string
		in       PolicyInput
		wantFlag bool
	}{
		{
			name: "contains_email_local_case_insensitive",
			in: PolicyInput{
				Password:    "MyALICE.SMITHPassphrase",
				Email:       "alice.smith@example.com",
				DisplayName: "Other Person",
			},
			wantFlag: true,
		},
		{
			name: "contains_display_name_word",
			in: PolicyInput{
				Password:    "secure-henderson-2026",
				Email:       "user@example.com",
				DisplayName: "Maya Henderson",
			},
			wantFlag: true,
		},
		{
			name: "short_email_local_and_name_under_4_allowed",
			in: PolicyInput{
				Password:    "secure-bob-ali-passphrase",
				Email:       "bob@example.com",
				DisplayName: "Ali Jo",
			},
			wantFlag: false,
		},
		{
			name: "unrelated_passphrase_ok",
			in: PolicyInput{
				Password:    "velvet-compass-orchard-seven",
				Email:       "alice.smith@example.com",
				DisplayName: "Alice Smith",
			},
			wantFlag: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := policy.Check(ctx, tc.in)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			has := slices.Contains(got, ViolationContainsPersonalInfo)
			if has != tc.wantFlag {
				t.Fatalf("containsPersonalInfo = %v (violations=%v), want %v", has, got, tc.wantFlag)
			}
		})
	}
}

func TestPasswordPolicyRepetitiveAndSequences(t *testing.T) {
	ctx := context.Background()
	policy := &PasswordPolicy{}

	cases := []struct {
		name           string
		password       string
		wantRepetitive bool
	}{
		{"single_rune_repeated", "aaaaaaaaaaaa", true},
		{"two_rune_block", "abababababab", true},
		{"three_rune_block", "abcabcabcabc", true},
		{"four_rune_block", "abcdabcdabcd", true},
		{"partial_final_block", "xyzxyzxyzxyzm"[:12], true},
		{"ascending_digits_wrap", "123456789012", true},
		{"descending_digits_wrap", "987654321098", true},
		{"ascending_letters", "abcdefghijkl", true},
		{"descending_letters", "lkjihgfedcba", true},
		{"normal_passphrase_no_symbols_ok", "correct horse battery staple", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := policy.Check(ctx, PolicyInput{Password: tc.password})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			has := slices.Contains(got, ViolationRepetitive)
			if has != tc.wantRepetitive {
				t.Fatalf("isRepetitive(%q) = %v (violations=%v), want %v", tc.password, has, got, tc.wantRepetitive)
			}
		})
	}
}

func TestPasswordPolicyAllViolationsTogetherAndBreachGating(t *testing.T) {
	ctx := context.Background()
	spy := &stubBreachChecker{count: 42}
	policy := &PasswordPolicy{Breach: spy}

	// Triggers TooShort, ControlChars, ContainsPersonalInfo, and Repetitive simultaneously.
	// Wait: "aaaa" repeated with "\n" breaks repetition, so test repetition + short + personal + control separately
	// and verify all 4 are collected when present.
	// Specifically: "\na\na\na\na" has blockLen=2 ("\na") repeated 4 times (len 8 < 12), contains control char '\n',
	// and matches email local part "\na\na" (len 4) — or more realistically, use a 4-char email local part "a\na\n".
	got, err := policy.Check(ctx, PolicyInput{
		Password:    "a\na\na\na\n",
		Email:       "a\na\n@example.com",
		DisplayName: "Alice",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	for _, want := range []Violation{
		ViolationTooShort,
		ViolationControlChars,
		ViolationContainsPersonalInfo,
		ViolationRepetitive,
	} {
		if !slices.Contains(got, want) {
			t.Fatalf("missing expected violation %q in %v", want, got)
		}
	}
	// Breach checker must NOT be called when other violations already failed.
	if spy.calls != 0 {
		t.Fatalf("Breach.Breached called %d times despite local violations, want 0", spy.calls)
	}

	// When no local violations exist, Breach.Breached is called once and ViolationBreached is added.
	got, err = policy.Check(ctx, PolicyInput{
		Password:    "velvet-compass-orchard-seven",
		Email:       "alice@example.com",
		DisplayName: "Alice Example",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if spy.calls != 1 {
		t.Fatalf("Breach.Breached called %d times, want 1", spy.calls)
	}
	if !slices.Equal(got, []Violation{ViolationBreached}) {
		t.Fatalf("got %v, want [%s]", got, ViolationBreached)
	}
}

func TestPasswordPolicyBreachInfraFailureDoesNotError(t *testing.T) {
	ctx := context.Background()
	failing := &stubBreachChecker{err: errors.New("upstream 503")}
	policy := &PasswordPolicy{Breach: failing}

	got, err := policy.Check(ctx, PolicyInput{
		Password:    "velvet-compass-orchard-seven",
		Email:       "alice@example.com",
		DisplayName: "Alice Example",
	})
	if err != nil {
		t.Fatalf("Check returned error on breach infrastructure failure: %v", err)
	}
	if len(got) != 0 {
		t.Fatalf("expected no violations on breach infra failure, got %v", got)
	}
	if failing.calls != 1 {
		t.Fatalf("expected 1 breach call, got %d", failing.calls)
	}
}
