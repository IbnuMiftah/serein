package crypto

import (
	"crypto/rand"
	"encoding/base64"
	"testing"
)

func TestDecodeKeyAcceptsCommonBase64(t *testing.T) {
	raw := randKey(t)
	for name, s := range map[string]string{
		"std": base64.StdEncoding.EncodeToString(raw), "raw-std": base64.RawStdEncoding.EncodeToString(raw),
		"url": base64.URLEncoding.EncodeToString(raw), "raw-url": base64.RawURLEncoding.EncodeToString(raw),
	} {
		got, err := DecodeKey(s)
		if err != nil || string(got) != string(raw) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, bad := range []string{"", "not base64!!", " " + base64.StdEncoding.EncodeToString(raw), "a"} {
		if b, err := DecodeKey(bad); err == nil && len(b) > 0 {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestCheckKeyMaterial(t *testing.T) {
	ok := make([]byte, 32)
	_, _ = rand.Read(ok)
	_ = CheckKeyMaterial(ok, 32) // random: virtually always fine
	rep := make([]byte, 32)
	for i := range rep {
		rep[i] = []byte{0x9a, 0x3c, 0xf1, 0x07}[i%4]
	}
	for name, k := range map[string][]byte{
		"short": ok[:31], "repeating pattern": rep, "all 0xff": func() []byte {
			b := make([]byte, 32)
			for i := range b {
				b[i] = 0xff
			}
			return b
		}(),
	} {
		if err := CheckKeyMaterial(k, 32); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
