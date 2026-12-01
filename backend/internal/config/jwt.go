package config

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"

	"serein/backend/internal/crypto"
)

const maxPreviousJWTKeys = 8

// JWTKeys holds the active Ed25519 signing key and the set of public keys accepted for verification
// (the active key plus any previous keys during rotation). All fields are unexported and every
// formatting, logging and marshaling method prints only key ids so private material cannot leak.
type JWTKeys struct {
	priv      ed25519.PrivateKey
	activeKID string
	pubs      map[string]ed25519.PublicKey
}

// NewJWTKeys builds a JWTKeys set from a 32-byte Ed25519 seed and optional previous public keys
// accepted for verification only.
func NewJWTKeys(seed []byte, previousPubs ...ed25519.PublicKey) (*JWTKeys, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("jwt key seed must be exactly %d bytes", ed25519.SeedSize)
	}
	if err := crypto.CheckKeyMaterial(seed, ed25519.SeedSize); err != nil {
		return nil, fmt.Errorf("jwt key seed rejected: %w", err)
	}
	if len(previousPubs) > maxPreviousJWTKeys {
		return nil, fmt.Errorf("at most %d previous jwt public keys", maxPreviousJWTKeys)
	}

	priv := ed25519.NewKeyFromSeed(seed)
	activePub := priv.Public().(ed25519.PublicKey)
	activeKID := jwtKID(activePub)

	pubs := make(map[string]ed25519.PublicKey, 1+len(previousPubs))
	pubs[activeKID] = clonePubKey(activePub)

	for _, pub := range previousPubs {
		if len(pub) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("previous jwt public key must be exactly %d bytes", ed25519.PublicKeySize)
		}
		kid := jwtKID(pub)
		if existing, exists := pubs[kid]; exists && !crypto.Equal(existing, pub) {
			return nil, errors.New("jwt key id collision between distinct public keys")
		}
		pubs[kid] = clonePubKey(pub)
	}

	return &JWTKeys{
		priv:      priv,
		activeKID: activeKID,
		pubs:      pubs,
	}, nil
}

// jwtKID returns the lower-case hex of the first 8 bytes of SHA-256(pub).
func jwtKID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

func clonePubKey(pub ed25519.PublicKey) ed25519.PublicKey {
	out := make(ed25519.PublicKey, len(pub))
	copy(out, pub)
	return out
}

// ActiveKID returns the key id of the active signing key.
func (k *JWTKeys) ActiveKID() string {
	if k == nil {
		return ""
	}
	return k.activeKID
}

// Sign signs msg with the active Ed25519 private key.
func (k *JWTKeys) Sign(msg []byte) []byte {
	return ed25519.Sign(k.priv, msg)
}

// PublicKey returns a copy of the Ed25519 public key for kid, or false if unknown.
func (k *JWTKeys) PublicKey(kid string) (ed25519.PublicKey, bool) {
	if k == nil {
		return nil, false
	}
	pub, ok := k.pubs[kid]
	if !ok {
		return nil, false
	}
	return clonePubKey(pub), true
}

func (k JWTKeys) kids() []string {
	ids := make([]string, 0, len(k.pubs))
	for id := range k.pubs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// Value receivers ensure both JWTKeys and *JWTKeys suppress raw private key bytes in fmt, slog and JSON.
func (k JWTKeys) String() string {
	return "JWTKeys{active=" + k.activeKID + ", kids=[" + strings.Join(k.kids(), ",") + "]}"
}

func (k JWTKeys) GoString() string     { return k.String() }
func (k JWTKeys) LogValue() slog.Value { return slog.StringValue(k.String()) }
func (k JWTKeys) MarshalText() ([]byte, error) {
	return []byte(k.String()), nil
}
func (k JWTKeys) MarshalJSON() ([]byte, error) {
	return json.Marshal(k.String())
}

func (l *loader) jwtSeed() []byte {
	raw, ok := l.secret("SEREIN_JWT_KEY")
	if !ok {
		return nil
	}
	seed, err := crypto.DecodeKey(raw)
	if err != nil {
		l.fail("SEREIN_JWT_KEY", "must be base64")
		return nil
	}
	if len(seed) != ed25519.SeedSize {
		l.fail("SEREIN_JWT_KEY", fmt.Sprintf("must decode to exactly %d bytes", ed25519.SeedSize))
		return nil
	}
	if err := crypto.CheckKeyMaterial(seed, ed25519.SeedSize); err != nil {
		l.fail("SEREIN_JWT_KEY", "rejected: "+err.Error())
		return nil
	}
	return seed
}

func (l *loader) jwtPreviousPublicKeys() []ed25519.PublicKey {
	raw, ok := l.lookup("SEREIN_JWT_PREVIOUS_PUBLIC_KEYS")
	raw = strings.TrimSpace(raw)
	if !ok || raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	if len(parts) > maxPreviousJWTKeys {
		l.fail("SEREIN_JWT_PREVIOUS_PUBLIC_KEYS", fmt.Sprintf("at most %d previous public keys", maxPreviousJWTKeys))
		return nil
	}
	out := make([]ed25519.PublicKey, 0, len(parts))
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			l.fail("SEREIN_JWT_PREVIOUS_PUBLIC_KEYS", "contains an empty entry")
			return nil
		}
		pub, err := crypto.DecodeKey(part)
		if err != nil {
			l.fail("SEREIN_JWT_PREVIOUS_PUBLIC_KEYS", "every key must be base64")
			return nil
		}
		if len(pub) != ed25519.PublicKeySize {
			l.fail("SEREIN_JWT_PREVIOUS_PUBLIC_KEYS", fmt.Sprintf("every key must decode to exactly %d bytes", ed25519.PublicKeySize))
			return nil
		}
		out = append(out, ed25519.PublicKey(pub))
	}
	return out
}
