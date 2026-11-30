package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func randKey(t testing.TB) []byte {
	t.Helper()
	for {
		k := make([]byte, KeySize)
		if _, err := rand.Read(k); err != nil {
			t.Fatal(err)
		}
		if CheckKeyMaterial(k, KeySize) == nil {
			return k
		}
	}
}

func newRing(t testing.TB, active string, ids ...string) (*KeyRing, map[string][]byte) {
	t.Helper()
	keys := map[string][]byte{}
	for _, id := range ids {
		keys[id] = randKey(t)
	}
	r, err := NewKeyRing(active, keys)
	if err != nil {
		t.Fatal(err)
	}
	return r, keys
}

func TestSealOpenRoundTrip(t *testing.T) {
	r, _ := newRing(t, "k1", "k1")
	for _, n := range []int{0, 1, 15, 16, 17, 255, 1024, 1 << 20} {
		pt := make([]byte, n)
		_, _ = rand.Read(pt)
		blob, err := r.Seal(pt, []byte("ctx"))
		if err != nil {
			t.Fatalf("size %d: seal: %v", n, err)
		}
		got, err := r.Open(blob, []byte("ctx"))
		if err != nil || !bytes.Equal(got, pt) {
			t.Fatalf("size %d: round trip failed: %v", n, err)
		}
	}
}

func TestSealIsRandomisedAndNoncesNeverRepeat(t *testing.T) {
	r, _ := newRing(t, "k1", "k1")
	pt := []byte("the same plaintext every time")
	const n = 20000
	idLen := 2 + len("k1")
	wrapNonces := make(map[string]bool, n)
	dataNonces := make(map[string]bool, n)
	wrapped := make(map[string]bool, n)
	blobs := make(map[string]bool, n)
	for i := 0; i < n; i++ {
		b, err := r.Seal(pt, nil)
		if err != nil {
			t.Fatal(err)
		}
		wn := string(b[idLen : idLen+nonceSize])
		wr := string(b[idLen+nonceSize : idLen+nonceSize+wrappedSize])
		dn := string(b[idLen+nonceSize+wrappedSize : idLen+2*nonceSize+wrappedSize])
		if wrapNonces[wn] || dataNonces[dn] || wrapped[wr] || blobs[string(b)] {
			t.Fatalf("repeat at iteration %d (nonce, wrapped key or whole blob)", i)
		}
		wrapNonces[wn], dataNonces[dn], wrapped[wr], blobs[string(b)] = true, true, true, true
	}
}

func TestOpenRejectsEveryBitFlip(t *testing.T) {
	r, _ := newRing(t, "k1", "k1")
	blob, _ := r.Seal([]byte("40 bytes of secret payload for tamper test"), []byte("ctx"))
	for i := range blob {
		for bit := 0; bit < 8; bit++ {
			mut := append([]byte(nil), blob...)
			mut[i] ^= 1 << bit
			if pt, err := r.Open(mut, []byte("ctx")); !errors.Is(err, ErrDecrypt) || pt != nil {
				t.Fatalf("flipping bit %d of byte %d was not rejected (err=%v)", bit, i, err)
			}
		}
	}
}

func TestOpenRejectsTruncationAndExtension(t *testing.T) {
	r, _ := newRing(t, "k1", "k1")
	blob, _ := r.Seal([]byte("payload"), nil)
	for n := 0; n < len(blob); n++ {
		if _, err := r.Open(blob[:n], nil); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("prefix of %d bytes opened or returned a different error: %v", n, err)
		}
	}
	if _, err := r.Open(append(append([]byte(nil), blob...), 0), nil); !errors.Is(err, ErrDecrypt) {
		t.Fatal("blob with an appended byte was accepted")
	}
}

func TestContextBinding(t *testing.T) {
	r, _ := newRing(t, "k1", "k1")
	blob, _ := r.Seal([]byte("totp secret"), []byte("user:1:totp"))
	if _, err := r.Open(blob, []byte("user:2:totp")); !errors.Is(err, ErrDecrypt) {
		t.Fatal("blob opened under a different context (it could be moved between rows or fields)")
	}
	if _, err := r.Open(blob, nil); !errors.Is(err, ErrDecrypt) {
		t.Fatal("blob opened without its context")
	}
	b2, _ := r.Seal([]byte("x"), nil)
	if _, err := r.Open(b2, []byte{}); err != nil {
		t.Fatal("nil and empty context must be equivalent")
	}
}

func TestWrongKeyAndUnknownID(t *testing.T) {
	r1, _ := newRing(t, "k1", "k1")
	r2, _ := newRing(t, "k1", "k1") // same id, different key
	blob, _ := r1.Seal([]byte("secret"), nil)
	if _, err := r2.Open(blob, nil); !errors.Is(err, ErrDecrypt) {
		t.Fatal("opened with a different key under the same id")
	}
	r3, _ := newRing(t, "other", "other")
	if _, err := r3.Open(blob, nil); !errors.Is(err, ErrDecrypt) {
		t.Fatal("opened with a ring that lacks the key id")
	}
}

func TestRotation(t *testing.T) {
	k1 := randKey(t)
	k2 := randKey(t)
	old, _ := NewKeyRing("k1", map[string][]byte{"k1": k1})
	rotated, err := NewKeyRing("k2", map[string][]byte{"k1": k1, "k2": k2})
	if err != nil {
		t.Fatal(err)
	}
	oldBlob, _ := old.Seal([]byte("sealed before rotation"), nil)
	if pt, err := rotated.Open(oldBlob, nil); err != nil || string(pt) != "sealed before rotation" {
		t.Fatalf("data sealed under the old key must stay readable after rotation: %v", err)
	}
	newBlob, _ := rotated.Seal([]byte("sealed after rotation"), nil)
	if newBlob[2] != 'k' || newBlob[3] != '2' {
		t.Fatalf("new data must be sealed under the active key k2, header=%q", newBlob[2:4])
	}
	if _, err := old.Open(newBlob, nil); !errors.Is(err, ErrDecrypt) {
		t.Fatal("a ring without k2 must not open data sealed under k2")
	}
}

func TestNewKeyRingValidation(t *testing.T) {
	good := randKey(t)
	other := randKey(t)
	zeros := make([]byte, KeySize)
	seq := make([]byte, KeySize)
	for i := range seq {
		seq[i] = byte(i)
	}
	cases := []struct {
		name   string
		active string
		keys   map[string][]byte
	}{
		{"no keys", "k1", nil},
		{"empty id", "", map[string][]byte{"": good}},
		{"upper-case id", "K1", map[string][]byte{"K1": good}},
		{"id with space", "k 1", map[string][]byte{"k 1": good}},
		{"id too long", strings.Repeat("a", 33), map[string][]byte{strings.Repeat("a", 33): good}},
		{"active not in ring", "k2", map[string][]byte{"k1": good}},
		{"short key", "k1", map[string][]byte{"k1": good[:16]}},
		{"long key", "k1", map[string][]byte{"k1": append(append([]byte(nil), good...), 1)}},
		{"all zero key", "k1", map[string][]byte{"k1": zeros}},
		{"sequential key", "k1", map[string][]byte{"k1": seq}},
		{"text key", "k1", map[string][]byte{"k1": []byte("0123456789abcdef0123456789abcdef")}},
		{"duplicate keys", "k1", map[string][]byte{"k1": good, "k2": append([]byte(nil), good...)}},
	}
	for _, c := range cases {
		if _, err := NewKeyRing(c.active, c.keys); err == nil {
			t.Errorf("%s: accepted, must be rejected", c.name)
		}
	}
	if _, err := NewKeyRing("k1", map[string][]byte{"k1": good, "k2": other}); err != nil {
		t.Errorf("valid two-key ring rejected: %v", err)
	}
}

func TestErrorsNeverContainKeyMaterial(t *testing.T) {
	key := randKey(t)
	key[0], key[1] = 0xAA, 0xBB
	_, err := NewKeyRing("K1", map[string][]byte{"K1": key}) // bad id -> error path
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, rep := range leakForms(key) {
		if strings.Contains(err.Error(), rep) {
			t.Fatalf("error text leaks key material: %q", err.Error())
		}
	}
}

func leakForms(key []byte) []string {
	return []string{
		base64.StdEncoding.EncodeToString(key), base64.RawURLEncoding.EncodeToString(key), hex.EncodeToString(key),
		fmt.Sprint(key), fmt.Sprint(key[:6]), fmt.Sprintf("%x", key), fmt.Sprintf("%v", key[:8]),
	}
}

func TestKeyRingNeverPrintsKeyMaterial(t *testing.T) {
	key := randKey(t)
	r, err := NewKeyRing("k1", map[string][]byte{"k1": key})
	if err != nil {
		t.Fatal(err)
	}
	var logBuf strings.Builder
	slog.New(slog.NewJSONHandler(&logBuf, nil)).Info("ring", "ring", r)
	outputs := []string{
		fmt.Sprintf("%v", r), fmt.Sprintf("%+v", r), fmt.Sprintf("%#v", r), fmt.Sprintf("%s", r),
		fmt.Sprintf("%v", struct{ R *KeyRing }{r}), fmt.Sprintf("%+v", struct{ R *KeyRing }{r}), logBuf.String(),
	}
	for _, out := range outputs {
		for _, rep := range leakForms(key) {
			if strings.Contains(out, rep) {
				t.Fatalf("output leaks key material (%q in %q)", rep, out)
			}
		}
	}
}

func TestSealRejectsOversizedPlaintext(t *testing.T) {
	r, _ := newRing(t, "k1", "k1")
	if _, err := r.Seal(make([]byte, MaxPlaintext+1), nil); err == nil {
		t.Fatal("oversized plaintext accepted")
	}
}

// FuzzOpen: arbitrary bytes must never panic and must never "decrypt".
func FuzzOpen(f *testing.F) {
	r, _ := newRing(f, "k1", "k1")
	valid, _ := r.Seal([]byte("seed"), []byte("ctx"))
	f.Add(valid, []byte("ctx"))
	f.Add([]byte{}, []byte{})
	f.Add([]byte{1, 2, 'k', '1'}, []byte("x"))
	f.Add(bytes.Repeat([]byte{0xff}, 200), []byte(nil))
	f.Fuzz(func(t *testing.T, blob, aad []byte) {
		pt, err := r.Open(blob, aad)
		if err == nil && !bytes.Equal(blob, valid) {
			t.Fatalf("fuzzer produced a blob that decrypts: %x -> %q", blob, pt)
		}
	})
}

// Every Seal must wrap a DIFFERENT random data key. (Nonces differing is not enough to prove this.)
func TestEachSealUsesAFreshDataKey(t *testing.T) {
	r, _ := newRing(t, "k1", "k1")
	kek := r.keks["k1"]
	idLen := 2 + len("k1")
	seen := map[string]bool{}
	for i := 0; i < 5000; i++ {
		b, _ := r.Seal([]byte("same"), nil)
		wrapNonce := b[idLen : idLen+nonceSize]
		wrapped := b[idLen+nonceSize : idLen+nonceSize+wrappedSize]
		dek, err := kek.Open(nil, wrapNonce, wrapped, wrapAAD(b[:idLen]))
		if err != nil {
			t.Fatal(err)
		}
		if seen[string(dek)] {
			t.Fatalf("data key reused at seal %d", i)
		}
		seen[string(dek)] = true
	}
}

func TestKeyIDOf(t *testing.T) {
	r, _ := newRing(t, "k7", "k7")
	blob, _ := r.Seal([]byte("x"), nil)
	if id, ok := KeyIDOf(blob); !ok || id != "k7" {
		t.Fatalf("KeyIDOf = %q, %v", id, ok)
	}
	for _, bad := range [][]byte{nil, {}, {1}, {2, 2, 'k', '1'}, blob[:20], append([]byte{1, 2, 'K', '!'}, make([]byte, 100)...)} {
		if id, ok := KeyIDOf(bad); ok {
			t.Errorf("accepted malformed blob, id=%q", id)
		}
	}
}
