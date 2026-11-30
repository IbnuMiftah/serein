package audit

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestScrubRedactsSecretLookingKeysAndValues(t *testing.T) {
	jwt := "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJl"
	tok := strings.Repeat("A", 43)
	in := map[string]any{
		"password":        "hunter2hunter2",
		"Password":        "x",
		"NEW_PASSWORD":    "x",
		"x-api-key":       "abc",
		"client_secret":   "s3cr3t",
		"refreshToken":    "r",
		"otp":             "123456",
		"backup_code":     "7K3QX-9M2VD",
		"private_key":     "k",
		"authorization":   "Bearer abc.def.ghi",
		"cookie":          "sid=1",
		"nested":          map[string]any{"api_key": "k", "fine": "yes", "deep": map[string]any{"token": "t"}},
		"list":            []any{"ok", jwt, map[string]any{"secret_value": "v", "n": 1}},
		"note":            "Bearer abc.def.ghi",
		"jwt_in_text":     jwt,
		"random_43":       tok,
		"pem":             "-----BEGIN PRIVATE KEY-----\nMIIE",
		"ok":              "fine",
		"count":           3,
		"token_count":     4,
		"token_type":      "access",
		"session_id":      "0b5c1c5e-1111-2222-3333-444444444444",
		"token_hash":      "ab12",
		"password_set_at": "2026-11-21T10:00:00Z",
		"forty_two":       strings.Repeat("A", 42),
		"forty_four":      strings.Repeat("A", 44),
		"pinned":          "keep me",
		"ping":            "keep me too",
		"pin":             "1234",
	}
	out, hits, err := scrubDetails(in)
	if err != nil {
		t.Fatal(err)
	}
	mustBeRedacted := [][]string{{"password"}, {"Password"}, {"NEW_PASSWORD"}, {"x-api-key"}, {"client_secret"}, {"refreshToken"}, {"otp"}, {"backup_code"},
		{"private_key"}, {"authorization"}, {"cookie"}, {"nested", "api_key"}, {"nested", "deep", "token"}, {"note"}, {"jwt_in_text"}, {"random_43"}, {"pem"}, {"pin"}}
	for _, path := range mustBeRedacted {
		if got := dig(out, path); got != Redacted {
			t.Errorf("%v = %v, want %s", path, got, Redacted)
		}
	}
	if got := dig(out, []string{"list"}).([]any); got[1] != Redacted || got[2].(map[string]any)["secret_value"] != Redacted || got[0] != "ok" || got[2].(map[string]any)["n"] != float64(1) {
		t.Errorf("list not scrubbed correctly: %v", got)
	}
	mustSurvive := map[string]any{"ok": "fine", "count": float64(3), "token_count": float64(4), "token_type": "access",
		"session_id": "0b5c1c5e-1111-2222-3333-444444444444", "token_hash": "ab12", "password_set_at": "2026-11-21T10:00:00Z",
		"forty_two": strings.Repeat("A", 42), "forty_four": strings.Repeat("A", 44), "pinned": "keep me", "ping": "keep me too"}
	for k, want := range mustSurvive {
		if out[k] != want {
			t.Errorf("%s was altered: %v", k, out[k])
		}
	}
	if len(hits) == 0 {
		t.Fatal("no hits reported")
	}
	for _, h := range hits {
		for _, secret := range []string{"hunter2", "s3cr3t", "7K3QX", "abc.def", "MIIE", jwt, tok} {
			if strings.Contains(h, secret) {
				t.Fatalf("hit text contains a secret value: %q", h)
			}
		}
	}
}

func dig(m map[string]any, path []string) any {
	var cur any = m
	for _, p := range path {
		cur = cur.(map[string]any)[p]
	}
	return cur
}

func TestScrubDoesNotMutateInputAndNormalisesTypes(t *testing.T) {
	type payload struct {
		When time.Time `json:"when"`
		N    int       `json:"n"`
	}
	in := map[string]any{"password": "keep-in-memory", "obj": payload{time.Date(2026, 11, 21, 0, 0, 0, 0, time.UTC), 5}}
	out, _, err := scrubDetails(in)
	if err != nil {
		t.Fatal(err)
	}
	if in["password"] != "keep-in-memory" {
		t.Fatal("input map was mutated")
	}
	if obj := out["obj"].(map[string]any); obj["when"] != "2026-11-21T00:00:00Z" || obj["n"] != float64(5) {
		t.Fatalf("struct not normalised through JSON: %v", obj)
	}
	if _, _, err := scrubDetails(map[string]any{"bad": make(chan int)}); err == nil {
		t.Fatal("unserialisable value accepted")
	}
	if out, hits, err := scrubDetails(nil); out != nil || hits != nil || err != nil {
		t.Fatal("nil details must stay nil")
	}
}

func TestScrubLimitsDepth(t *testing.T) {
	deep := map[string]any{"a": "end"}
	for i := 0; i < 20; i++ {
		deep = map[string]any{"n": deep}
	}
	out, hits, _ := scrubDetails(deep)
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), "end") || len(hits) == 0 {
		t.Fatalf("depth not limited: %s", raw)
	}
}

func TestSanitizeTextAndTruncate(t *testing.T) {
	cases := map[string]string{
		"plain":            "plain",
		"nul\x00inside":    "nulinside",
		"line1\r\nline2":   "line1line2", // CR/LF removed: no log forging
		"tab\there":        "tabhere",
		"bad\xffutf8":      "bad\uFFFDutf8",
		"c1\u0085control":  "c1control",
		"del\x7fchar":      "delchar",
		"emoji \U0001F600": "emoji \U0001F600",
	}
	for in, want := range cases {
		if got := sanitizeText(in, 100); got != want {
			t.Errorf("sanitizeText(%q) = %q, want %q", in, got, want)
		}
	}
	long := strings.Repeat("é", 200) // 2 bytes each
	got := sanitizeText(long, 11)
	if len(got) > 11 || strings.ContainsRune(got, '\uFFFD') || !reflect.DeepEqual([]rune(got), []rune(strings.Repeat("é", len([]rune(got))))) {
		t.Errorf("truncate split a character: %q (%d bytes)", got, len(got))
	}
}
