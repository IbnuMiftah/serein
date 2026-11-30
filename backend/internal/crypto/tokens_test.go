package crypto

import (
	"regexp"
	"strings"
	"testing"
)

func TestRandomToken(t *testing.T) {
	tok, err := NewSessionToken()
	if err != nil || len(tok) != 43 || !regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`).MatchString(tok) {
		t.Fatalf("bad session token %q (%v)", tok, err)
	}
	seen := map[string]bool{}
	for i := 0; i < 20000; i++ {
		x, _ := NewSessionToken()
		if seen[x] {
			t.Fatal("duplicate token")
		}
		seen[x] = true
	}
	for _, n := range []int{-1, 0, 15, 1025} {
		if _, err := RandomToken(n); err == nil {
			t.Errorf("size %d accepted", n)
		}
	}
}

func TestNumericCodeFormatAndRange(t *testing.T) {
	re := regexp.MustCompile(`^\d{6}$`)
	leadingZero := 0
	for i := 0; i < 20000; i++ {
		c, err := NumericCode(6)
		if err != nil || !re.MatchString(c) {
			t.Fatalf("bad code %q (%v)", c, err)
		}
		if c[0] == '0' {
			leadingZero++
		}
	}
	if leadingZero == 0 {
		t.Fatal("no code ever started with 0: padding or range is wrong")
	}
	for _, d := range []int{3, 11, 0, -2} {
		if _, err := NumericCode(d); err == nil {
			t.Errorf("%d digits accepted", d)
		}
	}
}

func TestNumericCodeIsUniform(t *testing.T) {
	const draws = 100000
	var counts [10]int
	for i := 0; i < draws; i++ {
		c, _ := NumericCode(4)
		counts[c[3]-'0']++ // last digit of a 4-digit code
	}
	for d, n := range counts {
		if n < 9300 || n > 10700 { // expected 10000, sd ~95: this is about +-7 sd
			t.Fatalf("digit %d appeared %d times of %d: distribution is not uniform", d, n, draws)
		}
	}
}

func TestBackupCode(t *testing.T) {
	re := regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]{5}-[0-9A-HJKMNP-TV-Z]{5}$`)
	seen := map[string]bool{}
	for i := 0; i < 20000; i++ {
		c, err := BackupCode()
		if err != nil || !re.MatchString(c) {
			t.Fatalf("bad backup code %q (%v)", c, err)
		}
		if seen[c] {
			t.Fatal("duplicate backup code")
		}
		seen[c] = true
	}
}

func TestNormalizeBackupCode(t *testing.T) {
	for in, want := range map[string]string{
		"7k3qx-9m2vd": "7K3QX9M2VD", "7K3QX 9M2VD": "7K3QX9M2VD", "OIL0-1": "0110" + "1", "abc-def": "ABCDEF",
	} {
		if got := NormalizeBackupCode(in); got != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, got, want)
		}
	}
	c, _ := BackupCode()
	if NormalizeBackupCode(strings.ToLower(c)) != NormalizeBackupCode(c) {
		t.Error("case must not matter")
	}
}

// Every one of the 32 symbols must be equally likely (no modulo bias).
func TestBackupCodeCharactersAreUniform(t *testing.T) {
	counts := map[rune]int{}
	const codes = 40000 // 400,000 characters over 32 symbols: expected 12,500 each, sd ~110
	for i := 0; i < codes; i++ {
		c, _ := BackupCode()
		for _, r := range strings.ReplaceAll(c, "-", "") {
			counts[r]++
		}
	}
	if len(counts) != 32 {
		t.Fatalf("expected 32 distinct symbols, saw %d", len(counts))
	}
	for r, n := range counts {
		if n < 11700 || n > 13300 {
			t.Fatalf("symbol %q appeared %d times (expected about 12500): biased", r, n)
		}
	}
}
