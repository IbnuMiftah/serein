package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"regexp"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"serein/backend/internal/audit"
	"serein/backend/internal/config"
	"serein/backend/internal/crypto"
)

const (
	defaultAccessTTL   = 10 * time.Minute
	defaultIdleTimeout = 30 * time.Minute
	defaultAbsoluteTTL = 12 * time.Hour
	maxUserAgentRunes  = 300
)

// Sentinel errors returned to callers. Messages are generic and never leak token material or failure cause.
var (
	ErrInvalidToken = errors.New("auth: invalid token")
	ErrTokenReuse   = errors.New("auth: refresh token reuse detected")
)

// SessionConfig controls token and session lifetimes.
type SessionConfig struct {
	AccessTTL   time.Duration
	IdleTimeout time.Duration
	AbsoluteTTL time.Duration
}

// DefaultSessionConfig returns the spec defaults (10m access, 30m idle, 12h absolute).
func DefaultSessionConfig() SessionConfig {
	return SessionConfig{
		AccessTTL:   defaultAccessTTL,
		IdleTimeout: defaultIdleTimeout,
		AbsoluteTTL: defaultAbsoluteTTL,
	}
}

// TokenPair is returned on session creation and refresh rotation.
type TokenPair struct {
	TokenType        string
	AccessToken      string
	RefreshToken     string
	AccessExpiresIn  int // seconds
	RefreshExpiresIn int // seconds
}

// SessionMeta captures client metadata stored on the session and audit records.
type SessionMeta struct {
	IP        netip.Addr
	UserAgent string
}

// RevokeReason matches the exact values allowed by sessions.sessions_reason_valid.
type RevokeReason string

const (
	RevokeReasonLogout          RevokeReason = "logout"
	RevokeReasonLogoutOthers    RevokeReason = "logout_others"
	RevokeReasonPasswordChange  RevokeReason = "password_change"
	RevokeReasonPasswordReset   RevokeReason = "password_reset"
	RevokeReasonRefreshReuse    RevokeReason = "refresh_reuse"
	RevokeReasonAdminForce      RevokeReason = "admin_force_logout"
	RevokeReasonRoleChange      RevokeReason = "role_change"
	RevokeReasonAccountDisabled RevokeReason = "account_disabled"
	RevokeReasonAccountDeleted  RevokeReason = "account_deleted"
	RevokeReasonExpired         RevokeReason = "expired"
)

func (r RevokeReason) valid() bool {
	switch r {
	case RevokeReasonLogout,
		RevokeReasonLogoutOthers,
		RevokeReasonPasswordChange,
		RevokeReasonPasswordReset,
		RevokeReasonRefreshReuse,
		RevokeReasonAdminForce,
		RevokeReasonRoleChange,
		RevokeReasonAccountDisabled,
		RevokeReasonAccountDeleted,
		RevokeReasonExpired:
		return true
	}
	return false
}

var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func isUUID(s string) bool { return uuidPattern.MatchString(s) }

type txBeginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// SessionService issues, validates, rotates and revokes access and refresh tokens.
type SessionService struct {
	db    DB
	jwt   *config.JWTKeys
	keyed *crypto.Hasher
	aud   *audit.Logger
	clock Clock
	cfg   SessionConfig
	log   *slog.Logger
}

// NewSessionService constructs a SessionService with injected dependencies.
func NewSessionService(db DB, jwtKeys *config.JWTKeys, keyed *crypto.Hasher, aud *audit.Logger, clock Clock, cfg SessionConfig, log *slog.Logger) *SessionService {
	if clock == nil {
		clock = SystemClock{}
	}
	if log == nil {
		log = slog.Default()
	}
	def := DefaultSessionConfig()
	if cfg.AccessTTL <= 0 {
		cfg.AccessTTL = def.AccessTTL
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = def.IdleTimeout
	}
	if cfg.AbsoluteTTL <= 0 {
		cfg.AbsoluteTTL = def.AbsoluteTTL
	}
	return &SessionService{
		db:    db,
		jwt:   jwtKeys,
		keyed: keyed,
		aud:   aud,
		clock: clock,
		cfg:   cfg,
		log:   log,
	}
}

func (s *SessionService) beginTx(ctx context.Context) (pgx.Tx, error) {
	b, ok := s.db.(txBeginner)
	if !ok {
		return nil, errors.New("auth: database does not support transactions")
	}
	tx, err := b.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("auth: begin transaction: %w", err)
	}
	return tx, nil
}

// Create opens a new session (token family) and issues the initial access and refresh token pair.
func (s *SessionService) Create(ctx context.Context, userID string, meta SessionMeta) (TokenPair, error) {
	if !isUUID(userID) {
		return TokenPair{}, ErrInvalidToken
	}
	now := s.clock.Now().UTC()
	absExp := now.Add(s.cfg.AbsoluteTTL)
	refreshExp := capExpiry(now.Add(s.cfg.IdleTimeout), absExp)

	refreshToken, err := crypto.NewSessionToken()
	if err != nil {
		return TokenPair{}, fmt.Errorf("auth: generate refresh token: %w", err)
	}
	tokenHash, err := s.keyed.SumString(crypto.PurposeRefreshToken, refreshToken)
	if err != nil {
		return TokenPair{}, fmt.Errorf("auth: hash refresh token: %w", err)
	}

	tx, err := s.beginTx(ctx)
	if err != nil {
		return TokenPair{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var sessionID string
	err = tx.QueryRow(ctx, `
		INSERT INTO sessions (user_id, created_at, last_seen_at, absolute_expires_at, ip, user_agent)
		VALUES ($1::uuid, $2, $2, $3, NULLIF($4::text, '')::inet, NULLIF($5::text, ''))
		RETURNING id::text`,
		userID, now, absExp, ipString(meta.IP), truncateRunes(meta.UserAgent, maxUserAgentRunes),
	).Scan(&sessionID)
	if err != nil {
		return TokenPair{}, fmt.Errorf("auth: insert session: %w", err)
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO refresh_tokens (session_id, token_hash, issued_at, expires_at)
		VALUES ($1::uuid, $2, $3, $4)`,
		sessionID, tokenHash, now, refreshExp,
	); err != nil {
		return TokenPair{}, fmt.Errorf("auth: insert refresh token: %w", err)
	}

	accessToken, err := s.issueAccessToken(userID, sessionID, now)
	if err != nil {
		return TokenPair{}, fmt.Errorf("auth: sign access token: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return TokenPair{}, fmt.Errorf("auth: commit session: %w", err)
	}

	s.recordAudit(ctx, audit.Event{
		ActorID:   userID,
		IP:        meta.IP,
		UserAgent: meta.UserAgent,
		Action:    "auth.session.create",
		Resource:  "session:" + sessionID,
		Outcome:   audit.OutcomeSuccess,
		Details:   map[string]any{"session_id": sessionID},
	})

	return TokenPair{
		TokenType:        "Bearer",
		AccessToken:      accessToken,
		RefreshToken:     refreshToken,
		AccessExpiresIn:  int(s.cfg.AccessTTL / time.Second),
		RefreshExpiresIn: int(refreshExp.Sub(now) / time.Second),
	}, nil
}

// Refresh rotates a single-use refresh token. Presenting an already-used token revokes the entire
// session family and commits that revocation before returning ErrTokenReuse.
func (s *SessionService) Refresh(ctx context.Context, refreshToken string, meta SessionMeta) (TokenPair, error) {
	if refreshToken == "" {
		s.recordAudit(ctx, audit.Event{
			IP:        meta.IP,
			UserAgent: meta.UserAgent,
			Action:    "auth.token.refresh",
			Resource:  "session",
			Outcome:   audit.OutcomeDenied,
		})
		return TokenPair{}, ErrInvalidToken
	}

	now := s.clock.Now().UTC()
	tokenHash, err := s.keyed.SumString(crypto.PurposeRefreshToken, refreshToken)
	if err != nil {
		return TokenPair{}, fmt.Errorf("auth: hash refresh token: %w", err)
	}

	tx, err := s.beginTx(ctx)
	if err != nil {
		return TokenPair{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var (
		tokenID    string
		sessionID  string
		tokenExp   time.Time
		usedAt     *time.Time
		userID     string
		lastSeenAt time.Time
		absExp     time.Time
		revokedAt  *time.Time
		userStatus string
	)
	// Row-level lock serialises concurrent refreshes of the same token so at most one succeeds
	// and every racing caller observes used_at IS NOT NULL (reuse).
	err = tx.QueryRow(ctx, `
		SELECT rt.id::text, rt.session_id::text, rt.expires_at, rt.used_at,
		       s.user_id::text, s.last_seen_at, s.absolute_expires_at, s.revoked_at,
		       u.status
		  FROM refresh_tokens rt
		  JOIN sessions s ON s.id = rt.session_id
		  JOIN users u ON u.id = s.user_id
		 WHERE rt.token_hash = $1
		   FOR UPDATE OF rt, s`,
		tokenHash,
	).Scan(&tokenID, &sessionID, &tokenExp, &usedAt, &userID, &lastSeenAt, &absExp, &revokedAt, &userStatus)
	if errors.Is(err, pgx.ErrNoRows) {
		s.recordAudit(ctx, audit.Event{
			IP:        meta.IP,
			UserAgent: meta.UserAgent,
			Action:    "auth.token.refresh",
			Resource:  "session",
			Outcome:   audit.OutcomeDenied,
		})
		return TokenPair{}, ErrInvalidToken
	}
	if err != nil {
		return TokenPair{}, fmt.Errorf("auth: lookup refresh token: %w", err)
	}

	// Reuse detection runs before revoked/expiry checks so presenting a rotated token always
	// triggers family revocation and ErrTokenReuse.
	if usedAt != nil {
		if _, err := tx.Exec(ctx, `
			UPDATE sessions
			   SET revoked_at = $2, revoked_reason = $3
			 WHERE id = $1::uuid AND revoked_at IS NULL`,
			sessionID, now, string(RevokeReasonRefreshReuse),
		); err != nil {
			return TokenPair{}, fmt.Errorf("auth: revoke reused session: %w", err)
		}
		if err := tx.Commit(ctx); err != nil {
			return TokenPair{}, fmt.Errorf("auth: commit reuse revocation: %w", err)
		}
		s.recordAudit(ctx, audit.Event{
			ActorID:   userID,
			IP:        meta.IP,
			UserAgent: meta.UserAgent,
			Action:    "auth.refresh.reuse_detected",
			Resource:  "session:" + sessionID,
			Outcome:   audit.OutcomeDenied,
			Details:   map[string]any{"session_id": sessionID},
		})
		return TokenPair{}, ErrTokenReuse
	}

	// Absolute lifetime reached: mark the session expired and commit that state transition.
	if !absExp.After(now) {
		if revokedAt == nil {
			if _, err := tx.Exec(ctx, `
				UPDATE sessions
				   SET revoked_at = $2, revoked_reason = $3
				 WHERE id = $1::uuid AND revoked_at IS NULL`,
				sessionID, now, string(RevokeReasonExpired),
			); err != nil {
				return TokenPair{}, fmt.Errorf("auth: expire session: %w", err)
			}
			if err := tx.Commit(ctx); err != nil {
				return TokenPair{}, fmt.Errorf("auth: commit session expiry: %w", err)
			}
		}
		s.recordAudit(ctx, audit.Event{
			ActorID:   userID,
			IP:        meta.IP,
			UserAgent: meta.UserAgent,
			Action:    "auth.token.refresh",
			Resource:  "session:" + sessionID,
			Outcome:   audit.OutcomeDenied,
			Details:   map[string]any{"session_id": sessionID},
		})
		return TokenPair{}, ErrInvalidToken
	}

	if revokedAt != nil || !tokenExp.After(now) || now.Sub(lastSeenAt) > s.cfg.IdleTimeout || userStatus != "active" {
		s.recordAudit(ctx, audit.Event{
			ActorID:   userID,
			IP:        meta.IP,
			UserAgent: meta.UserAgent,
			Action:    "auth.token.refresh",
			Resource:  "session:" + sessionID,
			Outcome:   audit.OutcomeDenied,
			Details:   map[string]any{"session_id": sessionID},
		})
		return TokenPair{}, ErrInvalidToken
	}

	newRefreshToken, err := crypto.NewSessionToken()
	if err != nil {
		return TokenPair{}, fmt.Errorf("auth: generate refresh token: %w", err)
	}
	newTokenHash, err := s.keyed.SumString(crypto.PurposeRefreshToken, newRefreshToken)
	if err != nil {
		return TokenPair{}, fmt.Errorf("auth: hash refresh token: %w", err)
	}
	newRefreshExp := capExpiry(now.Add(s.cfg.IdleTimeout), absExp)

	var newTokenID string
	if err := tx.QueryRow(ctx, `
		INSERT INTO refresh_tokens (session_id, token_hash, issued_at, expires_at)
		VALUES ($1::uuid, $2, $3, $4)
		RETURNING id::text`,
		sessionID, newTokenHash, now, newRefreshExp,
	).Scan(&newTokenID); err != nil {
		return TokenPair{}, fmt.Errorf("auth: insert rotated refresh token: %w", err)
	}

	if _, err := tx.Exec(ctx, `
		UPDATE refresh_tokens
		   SET used_at = $2, replaced_by = $3::uuid
		 WHERE id = $1::uuid`,
		tokenID, now, newTokenID,
	); err != nil {
		return TokenPair{}, fmt.Errorf("auth: mark refresh token used: %w", err)
	}

	if _, err := tx.Exec(ctx, `
		UPDATE sessions
		   SET last_seen_at = $2
		 WHERE id = $1::uuid`,
		sessionID, now,
	); err != nil {
		return TokenPair{}, fmt.Errorf("auth: update session last_seen_at: %w", err)
	}

	accessToken, err := s.issueAccessToken(userID, sessionID, now)
	if err != nil {
		return TokenPair{}, fmt.Errorf("auth: sign access token: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return TokenPair{}, fmt.Errorf("auth: commit refresh: %w", err)
	}

	s.recordAudit(ctx, audit.Event{
		ActorID:   userID,
		IP:        meta.IP,
		UserAgent: meta.UserAgent,
		Action:    "auth.token.refresh",
		Resource:  "session:" + sessionID,
		Outcome:   audit.OutcomeSuccess,
		Details:   map[string]any{"session_id": sessionID},
	})

	return TokenPair{
		TokenType:        "Bearer",
		AccessToken:      accessToken,
		RefreshToken:     newRefreshToken,
		AccessExpiresIn:  int(s.cfg.AccessTTL / time.Second),
		RefreshExpiresIn: int(newRefreshExp.Sub(now) / time.Second),
	}, nil
}

// Validate verifies the access token signature and claims, then confirms in PostgreSQL that
// the session is active, unrevoked, within its absolute lifetime, and belongs to an active user.
// Every failure returns ErrInvalidToken without revealing which check failed.
func (s *SessionService) Validate(ctx context.Context, accessToken string) (Claims, error) {
	claims, err := s.parseAccessToken(accessToken)
	if err != nil {
		return Claims{}, ErrInvalidToken
	}

	now := s.clock.Now().UTC()
	var ok int
	err = s.db.QueryRow(ctx, `
		SELECT 1
		  FROM sessions s
		  JOIN users u ON u.id = s.user_id
		 WHERE s.id = $1::uuid
		   AND s.user_id = $2::uuid
		   AND s.revoked_at IS NULL
		   AND s.absolute_expires_at > $3
		   AND u.status = 'active'`,
		claims.SessionID, claims.UserID, now,
	).Scan(&ok)
	if err != nil {
		return Claims{}, ErrInvalidToken
	}
	return claims, nil
}

// Logout revokes a single session if it is not already revoked.
func (s *SessionService) Logout(ctx context.Context, sessionID string) error {
	if !isUUID(sessionID) {
		return ErrInvalidToken
	}
	now := s.clock.Now().UTC()
	var userID string
	err := s.db.QueryRow(ctx, `
		UPDATE sessions
		   SET revoked_at = $2, revoked_reason = $3
		 WHERE id = $1::uuid AND revoked_at IS NULL
		RETURNING user_id::text`,
		sessionID, now, string(RevokeReasonLogout),
	).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("auth: logout session: %w", err)
	}
	s.recordAudit(ctx, audit.Event{
		ActorID:  userID,
		Action:   "auth.logout",
		Resource: "session:" + sessionID,
		Outcome:  audit.OutcomeSuccess,
		Details:  map[string]any{"session_id": sessionID},
	})
	return nil
}

// RevokeAll revokes every currently active session for userID and returns the number revoked.
func (s *SessionService) RevokeAll(ctx context.Context, userID string, reason RevokeReason) (int, error) {
	if !isUUID(userID) {
		return 0, ErrInvalidToken
	}
	if !reason.valid() {
		return 0, fmt.Errorf("auth: invalid revoke reason")
	}
	now := s.clock.Now().UTC()
	tag, err := s.db.Exec(ctx, `
		UPDATE sessions
		   SET revoked_at = $2, revoked_reason = $3
		 WHERE user_id = $1::uuid AND revoked_at IS NULL`,
		userID, now, string(reason),
	)
	if err != nil {
		return 0, fmt.Errorf("auth: revoke all sessions: %w", err)
	}
	n := int(tag.RowsAffected())
	s.recordAudit(ctx, audit.Event{
		ActorID:  userID,
		Action:   "account.session.revoke",
		Resource: "user:" + userID,
		Outcome:  audit.OutcomeSuccess,
		Details:  map[string]any{"reason": string(reason), "revoked_count": n},
	})
	return n, nil
}

// RevokeOthers revokes every currently active session for userID except keepSessionID.
func (s *SessionService) RevokeOthers(ctx context.Context, userID, keepSessionID string) (int, error) {
	if !isUUID(userID) || !isUUID(keepSessionID) {
		return 0, ErrInvalidToken
	}
	now := s.clock.Now().UTC()
	tag, err := s.db.Exec(ctx, `
		UPDATE sessions
		   SET revoked_at = $3, revoked_reason = $4
		 WHERE user_id = $1::uuid AND id <> $2::uuid AND revoked_at IS NULL`,
		userID, keepSessionID, now, string(RevokeReasonLogoutOthers),
	)
	if err != nil {
		return 0, fmt.Errorf("auth: revoke other sessions: %w", err)
	}
	n := int(tag.RowsAffected())
	s.recordAudit(ctx, audit.Event{
		ActorID:  userID,
		Action:   "account.session.revoke_others",
		Resource: "user:" + userID,
		Outcome:  audit.OutcomeSuccess,
		Details:  map[string]any{"kept_session_id": keepSessionID, "revoked_count": n},
	})
	return n, nil
}

func (s *SessionService) recordAudit(ctx context.Context, ev audit.Event) {
	if s.aud == nil {
		return
	}
	if _, err := s.aud.Record(ctx, ev); err != nil {
		s.log.Error("auth: failed to record audit event", "action", ev.Action, "err", err)
	}
}

func capExpiry(candidate, limit time.Time) time.Time {
	if candidate.After(limit) {
		return limit
	}
	return candidate
}

func ipString(ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	return ip.Unmap().String()
}

func truncateRunes(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	n := 0
	for i := range s {
		if n == max {
			return s[:i]
		}
		n++
	}
	return s
}
