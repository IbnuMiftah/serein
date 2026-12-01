package config

import (
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"serein/backend/internal/crypto"
)

// Env is the deployment environment. There is no default: an unset environment is an error, not "dev".
type Env string

const (
	EnvDev     Env = "dev"
	EnvStaging Env = "staging"
	EnvProd    Env = "prod"
)

const (
	appDBUser     = "serein_app" // the API must never connect as the owner or a superuser
	minDBPassword = 24
	maxSecretFile = 8 << 10
	maxKEKs       = 8
)

var kekIDPattern = regexp.MustCompile(`^[a-z0-9]{1,32}$`)

// Config is the validated, immutable configuration. Raw key bytes are not kept: they live only inside the
// opaque KeyRing, Hasher and JWTKeys.
type Config struct {
	Env         Env
	Addr        string
	DatabaseURL Secret
	Keys        *crypto.KeyRing
	Hasher      *crypto.Hasher
	JWT         *JWTKeys
}

// Problem is one configuration error. It names the variable and what is wrong, and never contains a value.
type Problem struct {
	Var string
	Msg string
}

// ValidationError lists every problem found.
type ValidationError struct{ Problems []Problem }

func (e *ValidationError) Error() string {
	var sb strings.Builder
	sb.WriteString("invalid configuration:")
	for _, p := range e.Problems {
		sb.WriteString("\n  - " + p.Var + ": " + p.Msg)
	}
	return sb.String()
}

// Lookup reads one variable (os.LookupEnv has this shape).
type Lookup func(key string) (value string, ok bool)

type loader struct {
	lookup   Lookup
	readFile func(path string) ([]byte, error)
	problems []Problem
}

func (l *loader) fail(v, msg string) { l.problems = append(l.problems, Problem{v, msg}) }

// FromEnv loads and validates the configuration from the process environment.
func FromEnv() (*Config, error) { return Load(os.LookupEnv, os.ReadFile) }

// Load validates the configuration read through lookup (and readFile for NAME_FILE secrets).
func Load(lookup Lookup, readFile func(string) ([]byte, error)) (*Config, error) {
	l := &loader{lookup: lookup, readFile: readFile}
	c := &Config{}

	c.Env = l.env()
	c.Addr = l.addr()

	if raw, ok := l.secret("SEREIN_DATABASE_URL"); ok {
		for _, msg := range checkDatabaseURL(raw, c.Env) {
			l.fail("SEREIN_DATABASE_URL", msg)
		}
		c.DatabaseURL = Secret(raw)
	}

	keks := l.keks()
	hmacKey := l.hmacKey()
	jwtSeed := l.jwtSeed()
	jwtPrevPubs := l.jwtPreviousPublicKeys()

	// Independent key domains: KEKs, the HMAC master key and the JWT seed must never reuse material.
	for id, k := range keks {
		if hmacKey != nil && crypto.Equal(hmacKey, k) {
			l.fail("SEREIN_HMAC_KEY", "must differ from the key-encryption key "+strings.ToUpper(id))
		}
		if jwtSeed != nil && crypto.Equal(jwtSeed, k) {
			l.fail("SEREIN_JWT_KEY", "must differ from the key-encryption key "+strings.ToUpper(id))
		}
	}
	if jwtSeed != nil && hmacKey != nil && crypto.Equal(jwtSeed, hmacKey) {
		l.fail("SEREIN_JWT_KEY", "must differ from SEREIN_HMAC_KEY")
	}

	if len(l.problems) > 0 {
		return nil, &ValidationError{Problems: l.problems}
	}
	active, _ := l.lookup("SEREIN_KEK_ACTIVE")
	ring, err := crypto.NewKeyRing(strings.TrimSpace(active), keks)
	if err != nil {
		return nil, &ValidationError{Problems: []Problem{{"SEREIN_KEK_*", sanitize(err)}}}
	}
	hasher, err := crypto.NewHasher(hmacKey)
	if err != nil {
		return nil, &ValidationError{Problems: []Problem{{"SEREIN_HMAC_KEY", sanitize(err)}}}
	}
	jwtKeys, err := NewJWTKeys(jwtSeed, jwtPrevPubs...)
	if err != nil {
		return nil, &ValidationError{Problems: []Problem{{"SEREIN_JWT_KEY", sanitize(err)}}}
	}
	c.Keys, c.Hasher, c.JWT = ring, hasher, jwtKeys
	return c, nil
}

func (l *loader) env() Env {
	v, ok := l.lookup("SEREIN_ENV")
	v = strings.TrimSpace(v)
	if !ok || v == "" {
		l.fail("SEREIN_ENV", "required: one of dev, staging, prod")
		return ""
	}
	switch Env(v) {
	case EnvDev, EnvStaging, EnvProd:
		return Env(v)
	}
	l.fail("SEREIN_ENV", "must be exactly one of dev, staging, prod")
	return ""
}

func (l *loader) addr() string {
	v, ok := l.lookup("SEREIN_ADDR")
	v = strings.TrimSpace(v)
	if !ok || v == "" {
		return ":8080"
	}
	_, port, err := net.SplitHostPort(v)
	if n, perr := strconv.Atoi(port); err != nil || perr != nil || n < 1 || n > 65535 {
		l.fail("SEREIN_ADDR", `must look like ":8080" or "127.0.0.1:8080" (port 1-65535)`)
		return ""
	}
	return v
}

// secret reads NAME or NAME_FILE (not both). Messages never include the value.
func (l *loader) secret(name string) (string, bool) {
	val, hasVal := l.lookup(name)
	file, hasFile := l.lookup(name + "_FILE")
	val, file = strings.TrimSpace(val), strings.TrimSpace(file)
	hasVal, hasFile = hasVal && val != "", hasFile && file != ""
	switch {
	case hasVal && hasFile:
		l.fail(name, "set either "+name+" or "+name+"_FILE, not both")
		return "", false
	case hasVal:
		return val, true
	case hasFile:
		b, err := l.readFile(file)
		if err != nil {
			l.fail(name+"_FILE", "cannot read the file")
			return "", false
		}
		if len(b) > maxSecretFile {
			l.fail(name+"_FILE", fmt.Sprintf("file is larger than %d bytes", maxSecretFile))
			return "", false
		}
		s := strings.TrimSpace(string(b))
		if s == "" {
			l.fail(name+"_FILE", "file is empty")
			return "", false
		}
		return s, true
	}
	l.fail(name, "required (or provide "+name+"_FILE)")
	return "", false
}

func (l *loader) keks() map[string][]byte {
	active, ok := l.lookup("SEREIN_KEK_ACTIVE")
	active = strings.TrimSpace(active)
	if !ok || active == "" {
		l.fail("SEREIN_KEK_ACTIVE", "required: the id of the key-encryption key for new data")
		return nil
	}
	if !kekIDPattern.MatchString(active) {
		l.fail("SEREIN_KEK_ACTIVE", "id must match [a-z0-9]{1,32}")
		return nil
	}
	ids := []string{active}
	if v, ok := l.lookup("SEREIN_KEK_IDS"); ok && strings.TrimSpace(v) != "" {
		ids = nil
		for _, id := range strings.Split(v, ",") {
			ids = append(ids, strings.TrimSpace(id))
		}
	}
	sort.Strings(ids)
	has := false
	out := map[string][]byte{}
	for _, id := range ids {
		if !kekIDPattern.MatchString(id) {
			l.fail("SEREIN_KEK_IDS", "every id must match [a-z0-9]{1,32}")
			return nil
		}
		if id == active {
			has = true
		}
		if _, dup := out[id]; dup {
			l.fail("SEREIN_KEK_IDS", "duplicate id "+id)
			continue
		}
		name := "SEREIN_KEK_" + strings.ToUpper(id)
		raw, ok := l.secret(name)
		if !ok {
			out[id] = nil
			continue
		}
		key, err := crypto.DecodeKey(raw)
		if err != nil {
			l.fail(name, "must be base64")
			continue
		}
		if len(key) != crypto.KeySize {
			l.fail(name, fmt.Sprintf("must decode to exactly %d bytes", crypto.KeySize))
			continue
		}
		if err := crypto.CheckKeyMaterial(key, crypto.KeySize); err != nil {
			l.fail(name, "rejected: "+err.Error())
			continue
		}
		out[id] = key
	}
	if len(out) > maxKEKs {
		l.fail("SEREIN_KEK_IDS", fmt.Sprintf("at most %d key ids", maxKEKs))
	}
	if !has {
		l.fail("SEREIN_KEK_IDS", "must include the active id "+active)
	}
	// drop failed (nil) entries so the later cross-checks only see good keys
	for id, k := range out {
		if k == nil {
			delete(out, id)
		}
	}
	return out
}

func (l *loader) hmacKey() []byte {
	raw, ok := l.secret("SEREIN_HMAC_KEY")
	if !ok {
		return nil
	}
	key, err := crypto.DecodeKey(raw)
	if err != nil {
		l.fail("SEREIN_HMAC_KEY", "must be base64")
		return nil
	}
	if err := crypto.CheckKeyMaterial(key, crypto.KeySize); err != nil {
		l.fail("SEREIN_HMAC_KEY", "rejected: "+err.Error())
		return nil
	}
	return key
}

// checkDatabaseURL returns problems without ever echoing any part of the URL.
func checkDatabaseURL(raw string, env Env) []string {
	var out []string
	u, err := url.Parse(raw)
	if err != nil {
		return []string{"is not a valid URL"}
	}
	if u.Scheme != "postgres" && u.Scheme != "postgresql" {
		out = append(out, `scheme must be "postgres" or "postgresql"`)
	}
	if u.Hostname() == "" {
		out = append(out, "host is missing")
	}
	if strings.Trim(u.Path, "/") == "" {
		out = append(out, "database name is missing")
	}
	if u.User == nil || u.User.Username() != appDBUser {
		out = append(out, "the API must connect as the least-privilege role "+appDBUser+" (never the owner or a superuser)")
	}
	if pw, _ := u.User.Password(); u.User == nil || len(pw) < minDBPassword {
		out = append(out, fmt.Sprintf("password must be set and at least %d characters", minDBPassword))
	}
	if env != EnvDev {
		switch u.Query().Get("sslmode") {
		case "require", "verify-ca", "verify-full":
		default:
			out = append(out, "outside dev, sslmode must be require, verify-ca or verify-full")
		}
	}
	return out
}

// sanitize returns the error text. The crypto package's errors never contain key material (it has a test
// for exactly that), so the text is safe to show.
func sanitize(err error) string { return err.Error() }

// String and LogValue show only non-secret facts.
func (c *Config) String() string {
	return fmt.Sprintf("Config{env=%s addr=%s database=%s keys=%v hasher=%v jwt=%v}", c.Env, c.Addr, redacted, c.Keys, c.Hasher, c.JWT)
}
func (c *Config) GoString() string { return c.String() }
func (c *Config) LogValue() slog.Value {
	return slog.GroupValue(slog.String("env", string(c.Env)), slog.String("addr", c.Addr),
		slog.String("database", redacted), slog.Any("keys", c.Keys), slog.Any("jwt", c.JWT))
}
