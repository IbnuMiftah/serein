package crypto

import (
	"bytes"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
)

// Known-answer test: RFC 4231, HMAC-SHA-256 test case 2.
func TestHMACKnownAnswerRFC4231(t *testing.T) {
	got := hex.EncodeToString(hmacSHA256([]byte("Jefe"), []byte("what do ya want for nothing?")))
	want := "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
	if got != want {
		t.Fatalf("HMAC-SHA-256 mismatch:\n got %s\nwant %s", got, want)
	}
}

// Known-answer test: RFC 5869 test case 1. Guards against swapping the arguments of the stdlib hkdf.Key.
func TestHKDFKnownAnswerRFC5869(t *testing.T) {
	ikm := bytes.Repeat([]byte{0x0b}, 22)
	salt, _ := hex.DecodeString("000102030405060708090a0b0c")
	info, _ := hex.DecodeString("f0f1f2f3f4f5f6f7f8f9")
	okm, err := hkdf.Key(sha256.New, ikm, salt, string(info), 42)
	if err != nil {
		t.Fatal(err)
	}
	want := "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
	if hex.EncodeToString(okm) != want {
		t.Fatalf("HKDF mismatch:\n got %x\nwant %s", okm, want)
	}
}

func master(t testing.TB) []byte { return randKey(t) }

func TestHasherBehaviour(t *testing.T) {
	m := master(t)
	h, err := NewHasher(m)
	if err != nil {
		t.Fatal(err)
	}
	a1, _ := h.SumString(PurposeVerifyCode, "123456")
	a2, _ := h.SumString(PurposeVerifyCode, "123456")
	if len(a1) != 32 || !Equal(a1, a2) {
		t.Fatal("must be deterministic and 32 bytes")
	}
	seen := map[string]Purpose{}
	for _, p := range allPurposes {
		d, err := h.SumString(p, "123456")
		if err != nil {
			t.Fatal(err)
		}
		if other, dup := seen[string(d)]; dup {
			t.Fatalf("purposes %q and %q give the same digest: no domain separation", other, p)
		}
		seen[string(d)] = p
	}
	h2, _ := NewHasher(master(t))
	b, _ := h2.SumString(PurposeVerifyCode, "123456")
	if Equal(a1, b) {
		t.Fatal("different master keys must give different digests")
	}
	d1, _ := h.SumString(PurposeVerifyCode, "123456")
	d2, _ := h.SumString(PurposeVerifyCode, "123457")
	if Equal(d1, d2) {
		t.Fatal("different inputs must give different digests")
	}
	if _, err := h.Sum(Purpose("nope"), []byte("x")); !errors.Is(err, ErrUnknownPurpose) {
		t.Fatal("unknown purpose must be rejected")
	}
}

func TestNewHasherRejectsWeakMaster(t *testing.T) {
	for name, m := range map[string][]byte{"short": make([]byte, 16), "zeros": make([]byte, 32), "text": []byte("0123456789abcdef0123456789abcdef")} {
		if _, err := NewHasher(m); err == nil {
			t.Errorf("%s master key accepted", name)
		}
	}
	long := make([]byte, 64)
	_, _ = rand.Read(long)
	if _, err := NewHasher(long); err != nil {
		t.Errorf("64-byte random master rejected: %v", err)
	}
}

func TestEqual(t *testing.T) {
	if !Equal([]byte("abc"), []byte("abc")) || Equal([]byte("abc"), []byte("abd")) || Equal([]byte("abc"), []byte("ab")) || !Equal(nil, []byte{}) {
		t.Fatal("Equal misbehaves")
	}
}
