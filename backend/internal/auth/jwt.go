package auth

import (
	gocrypto "crypto"
	"errors"
	"io"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"serein/backend/internal/config"
	"serein/backend/internal/crypto"
)

const (
	jwtIssuer           = "serein"
	jwtAudience         = "serein-api"
	jwtLeeway           = 5 * time.Second
	maxAccessTokenBytes = 4 << 10 // reject oversized tokens before parsing
)

// Claims is the verified identity extracted from an access token.
type Claims struct {
	UserID    string
	SessionID string
	TokenID   string
	IssuedAt  time.Time
	ExpiresAt time.Time
}

// accessTokenClaims carries only the minimal claims required by the spec:
// iss, aud, sub, sid, jti, iat, nbf, exp. Roles and email are intentionally
// absent so authorization always reads current state from PostgreSQL.
type accessTokenClaims struct {
	SessionID string `json:"sid"`
	jwt.RegisteredClaims
}

// jwtSigner adapts *config.JWTKeys to crypto.Signer for golang-jwt without ever
// exposing the raw Ed25519 private key outside package config.
type jwtSigner struct {
	keys *config.JWTKeys
}

func (s jwtSigner) Public() gocrypto.PublicKey {
	pub, _ := s.keys.PublicKey(s.keys.ActiveKID())
	return pub
}

func (s jwtSigner) Sign(_ io.Reader, digest []byte, opts gocrypto.SignerOpts) ([]byte, error) {
	if opts != nil && opts.HashFunc() != gocrypto.Hash(0) {
		return nil, errors.New("auth: ed25519 cannot sign pre-hashed message")
	}
	return s.keys.Sign(digest), nil
}

func (s *SessionService) issueAccessToken(userID, sessionID string, now time.Time) (string, error) {
	jti, err := crypto.RandomToken(16)
	if err != nil {
		return "", err
	}
	claims := accessTokenClaims{
		SessionID: sessionID,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    jwtIssuer,
			Subject:   userID,
			Audience:  jwt.ClaimStrings{jwtAudience},
			ExpiresAt: jwt.NewNumericDate(now.Add(s.cfg.AccessTTL)),
			NotBefore: jwt.NewNumericDate(now),
			IssuedAt:  jwt.NewNumericDate(now),
			ID:        jti,
		},
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodEdDSA, claims)
	tok.Header["kid"] = s.jwt.ActiveKID()
	return tok.SignedString(jwtSigner{keys: s.jwt})
}

func (s *SessionService) parseAccessToken(raw string) (Claims, error) {
	if len(raw) == 0 || len(raw) > maxAccessTokenBytes {
		return Claims{}, ErrInvalidToken
	}

	parser := jwt.NewParser(
		jwt.WithValidMethods([]string{"EdDSA"}),
		jwt.WithIssuer(jwtIssuer),
		jwt.WithAudience(jwtAudience),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithLeeway(jwtLeeway),
		jwt.WithTimeFunc(s.clock.Now),
	)

	var parsed accessTokenClaims
	tok, err := parser.ParseWithClaims(raw, &parsed, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodEd25519); !ok {
			return nil, ErrInvalidToken
		}
		kid, ok := t.Header["kid"].(string)
		if !ok || kid == "" {
			return nil, ErrInvalidToken
		}
		pub, ok := s.jwt.PublicKey(kid)
		if !ok {
			return nil, ErrInvalidToken
		}
		return pub, nil
	})
	if err != nil || tok == nil || !tok.Valid {
		return Claims{}, ErrInvalidToken
	}
	if !isUUID(parsed.Subject) || !isUUID(parsed.SessionID) || parsed.ID == "" {
		return Claims{}, ErrInvalidToken
	}
	if parsed.IssuedAt == nil || parsed.ExpiresAt == nil || parsed.NotBefore == nil {
		return Claims{}, ErrInvalidToken
	}

	return Claims{
		UserID:    parsed.Subject,
		SessionID: parsed.SessionID,
		TokenID:   parsed.ID,
		IssuedAt:  parsed.IssuedAt.Time,
		ExpiresAt: parsed.ExpiresAt.Time,
	}, nil
}
