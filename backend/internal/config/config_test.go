package config

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func b64key(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

func hex32() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%x", b) // 32 hex chars: URL-safe strong password
}

// goodEnv returns a complete, valid environment.
func goodEnv() map[string]string {
	return map[string]string{
		"SEREIN_ENV":          "prod",
		"SEREIN_DATABASE_URL": "postgres://serein_app:" + hex32() + "@postgres:5432/serein?sslmode=require",
		"SEREIN_KEK_ACTIVE":   "k1",
		"SEREIN_KEK_K1":       b64key(32),
		"SEREIN_HMAC_KEY":     b64key(32),
		"SEREIN_JWT_KEY":      b64key(32),
	}
}

func load(env map[string]string) (*Config, error) {
	return Load(func(k string) (string, bool) { v, ok := env[k]; return v, ok },
		func(p string) ([]byte, error) { return os.ReadFile(p) })
}

func problems(t *testing.T, err error) []Problem {
	t.Helper()
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("expected *ValidationError, got %T: %v", err, err)
	}
	return ve.Problems
}

func mentions(ps []Problem, v string) bool {
	for _, p := range ps {
		if p.Var == v {
			return true
		}
	}
	return false
}

func TestValidConfigLoads(t *testing.T) {
	cfg, err := load(goodEnv())
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Env != EnvProd || cfg.Addr != ":8080" || cfg.Keys.ActiveID() != "k1" || cfg.JWT == nil {
		t.Fatalf("unexpected config: %v", cfg)
	}
	blob, err := cfg.Keys.Seal([]byte("hello"), []byte("ctx"))
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := cfg.Keys.Open(blob, []byte("ctx")); err != nil || string(pt) != "hello" {
		t.Fatalf("keys from config do not work: %v", err)
	}
	if d, err := cfg.Hasher.SumString("verify-code", "123456"); err != nil || len(d) != 32 {
		t.Fatalf("hasher from config does not work: %v", err)
	}
	sig := cfg.JWT.Sign([]byte("token-payload"))
	pub, ok := cfg.JWT.PublicKey(cfg.JWT.ActiveKID())
	if !ok || !ed25519.Verify(pub, []byte("token-payload"), sig) {
		t.Fatalf("jwt keys from config do not sign/verify")
	}
}

func TestFailsClosedWhenARequiredVariableIsMissing(t *testing.T) {
	for _, name := range []string{"SEREIN_ENV", "SEREIN_DATABASE_URL", "SEREIN_KEK_ACTIVE", "SEREIN_KEK_K1", "SEREIN_HMAC_KEY", "SEREIN_JWT_KEY"} {
		env := goodEnv()
		delete(env, name)
		cfg, err := load(env)
		if err == nil || cfg != nil {
			t.Errorf("without %s the server would start", name)
			continue
		}
		if !mentions(problems(t, err), name) {
			t.Errorf("error for missing %s does not name it: %v", name, err)
		}
	}
	if cfg, err := load(map[string]string{}); err == nil || cfg != nil {
		t.Fatal("empty environment accepted")
	}
}

func TestEmptyValuesCountAsMissing(t *testing.T) {
	for _, name := range []string{"SEREIN_ENV", "SEREIN_DATABASE_URL", "SEREIN_KEK_K1", "SEREIN_HMAC_KEY", "SEREIN_JWT_KEY"} {
		env := goodEnv()
		env[name] = "   "
		if _, err := load(env); err == nil {
			t.Errorf("blank %s accepted", name)
		}
	}
}

func TestInvalidValuesAreRejected(t *testing.T) {
	bad := map[string]func(map[string]string){
		"env 'production'":  func(e map[string]string) { e["SEREIN_ENV"] = "production" },
		"env 'Prod'":        func(e map[string]string) { e["SEREIN_ENV"] = "Prod" },
		"addr without port": func(e map[string]string) { e["SEREIN_ADDR"] = "localhost" },
		"addr port 0":       func(e map[string]string) { e["SEREIN_ADDR"] = ":0" },
		"addr port too big": func(e map[string]string) { e["SEREIN_ADDR"] = ":70000" },
		"addr non numeric":  func(e map[string]string) { e["SEREIN_ADDR"] = ":http" },
		"kek not base64":    func(e map[string]string) { e["SEREIN_KEK_K1"] = "not base64 at all!!" },
		"kek 16 bytes":      func(e map[string]string) { e["SEREIN_KEK_K1"] = b64key(16) },
		"kek 33 bytes":      func(e map[string]string) { e["SEREIN_KEK_K1"] = b64key(33) },
		"kek all zero":      func(e map[string]string) { e["SEREIN_KEK_K1"] = base64.StdEncoding.EncodeToString(make([]byte, 32)) },
		"kek typed passphrase": func(e map[string]string) {
			e["SEREIN_KEK_K1"] = base64.StdEncoding.EncodeToString([]byte("correct-horse-battery-staple-123"))
		},
		"hmac 16 bytes":   func(e map[string]string) { e["SEREIN_HMAC_KEY"] = b64key(16) },
		"hmac not base64": func(e map[string]string) { e["SEREIN_HMAC_KEY"] = "%%%" },
		"hmac equals kek": func(e map[string]string) { e["SEREIN_HMAC_KEY"] = e["SEREIN_KEK_K1"] },
		"jwt not base64":  func(e map[string]string) { e["SEREIN_JWT_KEY"] = "not-base64!!!" },
		"jwt 16 bytes":    func(e map[string]string) { e["SEREIN_JWT_KEY"] = b64key(16) },
		"jwt 33 bytes":    func(e map[string]string) { e["SEREIN_JWT_KEY"] = b64key(33) },
		"jwt 64 bytes":    func(e map[string]string) { e["SEREIN_JWT_KEY"] = b64key(64) },
		"jwt all zero":    func(e map[string]string) { e["SEREIN_JWT_KEY"] = base64.StdEncoding.EncodeToString(make([]byte, 32)) },
		"jwt typed passphrase": func(e map[string]string) {
			e["SEREIN_JWT_KEY"] = base64.StdEncoding.EncodeToString([]byte("correct-horse-battery-staple-123"))
		},
		"jwt equals kek":        func(e map[string]string) { e["SEREIN_JWT_KEY"] = e["SEREIN_KEK_K1"] },
		"jwt equals hmac":       func(e map[string]string) { e["SEREIN_JWT_KEY"] = e["SEREIN_HMAC_KEY"] },
		"jwt prev not base64":   func(e map[string]string) { e["SEREIN_JWT_PREVIOUS_PUBLIC_KEYS"] = "%%%" },
		"jwt prev wrong length": func(e map[string]string) { e["SEREIN_JWT_PREVIOUS_PUBLIC_KEYS"] = b64key(16) },
		"jwt prev 33 bytes":     func(e map[string]string) { e["SEREIN_JWT_PREVIOUS_PUBLIC_KEYS"] = b64key(33) },
		"jwt prev empty entry":  func(e map[string]string) { e["SEREIN_JWT_PREVIOUS_PUBLIC_KEYS"] = b64key(32) + ",," + b64key(32) },
		"bad active id":         func(e map[string]string) { e["SEREIN_KEK_ACTIVE"] = "K 1" },
		"active not in ids":     func(e map[string]string) { e["SEREIN_KEK_IDS"] = "k2"; e["SEREIN_KEK_K2"] = b64key(32) },
		"duplicate ids":         func(e map[string]string) { e["SEREIN_KEK_IDS"] = "k1,k1" },
		"two identical keks":    func(e map[string]string) { e["SEREIN_KEK_IDS"] = "k1,k2"; e["SEREIN_KEK_K2"] = e["SEREIN_KEK_K1"] },
		"listed kek has no key": func(e map[string]string) { e["SEREIN_KEK_IDS"] = "k1,k2" },
	}
	for name, mutate := range bad {
		env := goodEnv()
		mutate(env)
		if cfg, err := load(env); err == nil || cfg != nil {
			t.Errorf("%s: accepted, must fail", name)
		}
	}
}

func TestDatabaseURLRules(t *testing.T) {
	pw := hex32()
	cases := []struct {
		name, url, env string
		ok             bool
	}{
		{"valid prod", "postgres://serein_app:" + pw + "@db:5432/serein?sslmode=require", "prod", true},
		{"valid verify-full", "postgresql://serein_app:" + pw + "@db/serein?sslmode=verify-full", "staging", true},
		{"dev may skip tls", "postgres://serein_app:" + pw + "@postgres:5432/serein?sslmode=disable", "dev", true},
		{"owner user", "postgres://serein_owner:" + pw + "@db/serein?sslmode=require", "prod", false},
		{"superuser", "postgres://postgres:" + pw + "@db/serein?sslmode=require", "prod", false},
		{"owner even in dev", "postgres://serein_owner:" + pw + "@db/serein", "dev", false},
		{"no user", "postgres://db/serein?sslmode=require", "prod", false},
		{"no password", "postgres://serein_app@db/serein?sslmode=require", "prod", false},
		{"short password", "postgres://serein_app:short@db/serein?sslmode=require", "prod", false},
		{"prod without tls", "postgres://serein_app:" + pw + "@db/serein?sslmode=disable", "prod", false},
		{"prod tls unspecified", "postgres://serein_app:" + pw + "@db/serein", "prod", false},
		{"staging prefer", "postgres://serein_app:" + pw + "@db/serein?sslmode=prefer", "staging", false},
		{"wrong scheme", "mysql://serein_app:" + pw + "@db/serein", "dev", false},
		{"no host", "postgres://serein_app:" + pw + "@/serein", "dev", false},
		{"no database", "postgres://serein_app:" + pw + "@db/?sslmode=require", "prod", false},
		{"garbage", "::::not a url", "dev", false},
	}
	for _, c := range cases {
		env := goodEnv()
		env["SEREIN_ENV"], env["SEREIN_DATABASE_URL"] = c.env, c.url
		_, err := load(env)
		if c.ok && err != nil {
			t.Errorf("%s: rejected: %v", c.name, err)
		}
		if !c.ok && err == nil {
			t.Errorf("%s: accepted, must be rejected", c.name)
		}
	}
}

func TestAllProblemsReportedTogether(t *testing.T) {
	env := goodEnv()
	delete(env, "SEREIN_ENV")
	env["SEREIN_KEK_K1"] = b64key(16)
	env["SEREIN_HMAC_KEY"] = "%%%"
	env["SEREIN_JWT_KEY"] = b64key(16)
	env["SEREIN_DATABASE_URL"] = "postgres://postgres:short@db/serein"
	ps := problems(t, mustFail(t, env))
	for _, v := range []string{"SEREIN_ENV", "SEREIN_KEK_K1", "SEREIN_HMAC_KEY", "SEREIN_JWT_KEY", "SEREIN_DATABASE_URL"} {
		if !mentions(ps, v) {
			t.Errorf("problem list is missing %s: %v", v, ps)
		}
	}
}

func mustFail(t *testing.T, env map[string]string) error {
	t.Helper()
	cfg, err := load(env)
	if err == nil || cfg != nil {
		t.Fatal("expected a failure")
	}
	return err
}

func TestSecretsFromFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	env := goodEnv()
	hmac := env["SEREIN_HMAC_KEY"]
	delete(env, "SEREIN_HMAC_KEY")
	env["SEREIN_HMAC_KEY_FILE"] = write("hmac", hmac+"\r\n") // trailing newline is normal in secret files
	jwtKey := env["SEREIN_JWT_KEY"]
	delete(env, "SEREIN_JWT_KEY")
	env["SEREIN_JWT_KEY_FILE"] = write("jwt", jwtKey+"\n")
	if _, err := load(env); err != nil {
		t.Fatalf("secret from file rejected: %v", err)
	}
	env["SEREIN_HMAC_KEY"] = hmac // both set
	if !mentions(problems(t, mustFail(t, env)), "SEREIN_HMAC_KEY") {
		t.Error("setting both NAME and NAME_FILE must be an error")
	}
	delete(env, "SEREIN_HMAC_KEY")
	env["SEREIN_HMAC_KEY_FILE"] = filepath.Join(dir, "does-not-exist")
	if !mentions(problems(t, mustFail(t, env)), "SEREIN_HMAC_KEY_FILE") {
		t.Error("unreadable file must be an error")
	}
	env["SEREIN_HMAC_KEY_FILE"] = write("empty", "  \n")
	if !mentions(problems(t, mustFail(t, env)), "SEREIN_HMAC_KEY_FILE") {
		t.Error("empty file must be an error")
	}
	env["SEREIN_HMAC_KEY_FILE"] = write("huge", strings.Repeat("A", maxSecretFile+1))
	if !mentions(problems(t, mustFail(t, env)), "SEREIN_HMAC_KEY_FILE") {
		t.Error("oversized file must be an error")
	}
}

// Error messages must never contain a secret value, even when the secret is the thing that is wrong.
func TestErrorsNeverContainSecrets(t *testing.T) {
	pw := "PLANTED-" + hex32() + "-PASSWORD"
	kek := b64key(16) // wrong length on purpose
	hmacBad := "PLANTED/not+base64==" + hex32()
	jwtBad := "PLANTED/jwt+not-base64==" + hex32()
	prevBad := "PLANTED/prev+not-base64==" + hex32()
	env := goodEnv()
	env["SEREIN_DATABASE_URL"] = "postgres://postgres:" + pw + "@leaky-host.internal:5432/leakydb?sslmode=disable"
	env["SEREIN_ENV"] = "prod"
	env["SEREIN_KEK_K1"] = kek
	env["SEREIN_HMAC_KEY"] = hmacBad
	env["SEREIN_JWT_KEY"] = jwtBad
	env["SEREIN_JWT_PREVIOUS_PUBLIC_KEYS"] = prevBad
	msg := mustFail(t, env).Error()
	for _, secret := range []string{pw, kek, hmacBad, jwtBad, prevBad, "leaky-host", "leakydb", "postgres:" + pw} {
		if strings.Contains(msg, secret) {
			t.Fatalf("error message leaks %q:\n%s", secret, msg)
		}
	}
}

func TestSecretAndConfigNeverPrintSecrets(t *testing.T) {
	env := goodEnv()
	seedBytes, err := base64.StdEncoding.DecodeString(env["SEREIN_JWT_KEY"])
	if err != nil {
		t.Fatal(err)
	}
	priv := ed25519.NewKeyFromSeed(seedBytes)
	cfg, err := load(env)
	if err != nil {
		t.Fatal(err)
	}
	dbURL := env["SEREIN_DATABASE_URL"]
	dbPassword := strings.Split(strings.Split(dbURL, "@")[0], ":")[2]
	var buf strings.Builder
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("startup", "config", cfg, "db", cfg.DatabaseURL, "jwt", cfg.JWT)
	js, _ := json.Marshal(cfg)
	jsSecret, _ := json.Marshal(cfg.DatabaseURL)
	jsJWT, _ := json.Marshal(cfg.JWT)
	outs := []string{
		fmt.Sprintf("%v", cfg), fmt.Sprintf("%+v", cfg), fmt.Sprintf("%#v", cfg), fmt.Sprintf("%s", cfg),
		fmt.Sprintf("%v", cfg.DatabaseURL), fmt.Sprintf("%+v", cfg.DatabaseURL), fmt.Sprintf("%#v", cfg.DatabaseURL),
		fmt.Sprintf("%s", cfg.DatabaseURL), fmt.Sprintf("%x", cfg.DatabaseURL), fmt.Sprintf("%q", cfg.DatabaseURL),
		fmt.Sprintf("%v", *cfg), fmt.Sprintf("%+v", *cfg),
		fmt.Sprintf("%v", cfg.JWT), fmt.Sprintf("%+v", cfg.JWT), fmt.Sprintf("%#v", cfg.JWT), fmt.Sprintf("%s", cfg.JWT),
		fmt.Sprintf("%v", *cfg.JWT), fmt.Sprintf("%+v", *cfg.JWT), fmt.Sprintf("%#v", *cfg.JWT), fmt.Sprintf("%s", *cfg.JWT),
		string(js), string(jsSecret), string(jsJWT), buf.String(),
	}
	needles := []string{
		dbURL, dbPassword, env["SEREIN_KEK_K1"], env["SEREIN_HMAC_KEY"], env["SEREIN_JWT_KEY"], "serein_app:",
		hex.EncodeToString(seedBytes),
		hex.EncodeToString(priv),
		base64.StdEncoding.EncodeToString(priv),
		fmt.Sprintf("%v", seedBytes),
		fmt.Sprintf("%v", []byte(priv)),
	}
	for _, out := range outs {
		for _, n := range needles {
			if strings.Contains(out, n) {
				t.Fatalf("output leaks %q: %s", n, out)
			}
		}
	}
	if cfg.DatabaseURL.Reveal() != dbURL {
		t.Fatal("Reveal must return the real value")
	}
	if !strings.Contains(fmt.Sprintf("%v", cfg.JWT), cfg.JWT.ActiveKID()) {
		t.Fatalf("JWTKeys formatting should include active kid %q: %v", cfg.JWT.ActiveKID(), cfg.JWT)
	}
}

func TestAddrOverride(t *testing.T) {
	env := goodEnv()
	env["SEREIN_ADDR"] = "127.0.0.1:9090"
	cfg, err := load(env)
	if err != nil || cfg.Addr != "127.0.0.1:9090" {
		t.Fatalf("addr override failed: %v %v", cfg, err)
	}
}

func TestKeyRotationConfiguration(t *testing.T) {
	env := goodEnv()
	env["SEREIN_KEK_ACTIVE"] = "k2"
	env["SEREIN_KEK_IDS"] = "k1, k2"
	env["SEREIN_KEK_K2"] = b64key(32)
	cfg, err := load(env)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(cfg.Keys.IDs(), ","); got != "k1,k2" || cfg.Keys.ActiveID() != "k2" {
		t.Fatalf("rotation config wrong: ids=%s active=%s", got, cfg.Keys.ActiveID())
	}
}

func TestJWTKeyRotationAndKID(t *testing.T) {
	oldPub, oldPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldSum := sha256.Sum256(oldPub)
	wantOldKID := hex.EncodeToString(oldSum[:8])

	env := goodEnv()
	env["SEREIN_JWT_PREVIOUS_PUBLIC_KEYS"] = base64.StdEncoding.EncodeToString(oldPub)
	cfg, err := load(env)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.JWT.ActiveKID()) != 16 {
		t.Fatalf("expected 16-char hex active kid, got %q", cfg.JWT.ActiveKID())
	}
	if cfg.JWT.ActiveKID() == wantOldKID {
		t.Fatalf("active kid unexpectedly equals old kid")
	}

	gotOldPub, ok := cfg.JWT.PublicKey(wantOldKID)
	if !ok {
		t.Fatalf("previous public key %q not found", wantOldKID)
	}
	oldSig := ed25519.Sign(oldPriv, []byte("from-old-key"))
	if !ed25519.Verify(gotOldPub, []byte("from-old-key"), oldSig) {
		t.Fatal("previous public key failed to verify signature from old private key")
	}

	// Mutating the returned slice must not corrupt the key set.
	gotOldPub[0] ^= 0xff
	gotAgain, ok := cfg.JWT.PublicKey(wantOldKID)
	if !ok || !ed25519.Verify(gotAgain, []byte("from-old-key"), oldSig) {
		t.Fatal("mutating returned public key corrupted JWTKeys")
	}

	if _, ok := cfg.JWT.PublicKey("0000000000000000"); ok {
		t.Fatal("unknown kid must return false")
	}
}

// The URL checker must never panic, and every problem it reports must be one of these FIXED strings:
// that is the strongest form of "never echoes the input" (an input can only ever pick a message, not appear in one).
var fixedURLProblems = map[string]bool{
	"is not a valid URL":                        true,
	`scheme must be "postgres" or "postgresql"`: true,
	"host is missing":                           true,
	"database name is missing":                  true,
	"the API must connect as the least-privilege role serein_app (never the owner or a superuser)": true,
	"password must be set and at least 24 characters":                                              true,
	"outside dev, sslmode must be require, verify-ca or verify-full":                               true,
}

func FuzzCheckDatabaseURL(f *testing.F) {
	f.Add("postgres://serein_app:secretsecretsecretsecret1@db:5432/serein?sslmode=require")
	f.Add("postgres://postgres:x@h/d")
	f.Add("::::")
	f.Add("")
	f.Add("postgres")
	f.Fuzz(func(t *testing.T, raw string) {
		for _, env := range []Env{EnvDev, EnvProd} {
			for _, msg := range checkDatabaseURL(raw, env) {
				if !fixedURLProblems[msg] {
					t.Fatalf("problem text is not one of the fixed messages (input may be echoed): %q", msg)
				}
			}
		}
	})
}

// Bad-base64 and wrong-length values must not appear in the error either.
func TestBadEncodingErrorsDoNotEchoValues(t *testing.T) {
	kekBad := "PLANTED/kek+not-base64!!" + hex32()
	hmacBad := "PLANTED/hmac+not-base64!!" + hex32()
	jwtBad := "PLANTED/jwt+not-base64!!" + hex32()
	env := goodEnv()
	env["SEREIN_KEK_K1"] = kekBad
	env["SEREIN_HMAC_KEY"] = hmacBad
	env["SEREIN_JWT_KEY"] = jwtBad
	msg := mustFail(t, env).Error()
	for _, secret := range []string{kekBad, hmacBad, jwtBad, "PLANTED"} {
		if strings.Contains(msg, secret) {
			t.Fatalf("error message leaks %q:\n%s", secret, msg)
		}
	}
}
