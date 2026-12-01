package auth

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"serein/backend/internal/audit"
	"serein/backend/internal/crypto"
)

const (
	minEmailLen = 3
	maxEmailLen = 254
)

var (
	// ErrInvalidInput is returned for syntactically invalid login inputs before any DB access.
	ErrInvalidInput = errors.New("auth: invalid input")
	// ErrInvalidCredentials is the single uniform error returned for every credential failure
	// (unknown account, inactive status, missing credential, wrong password, malformed hash).
	ErrInvalidCredentials = errors.New("auth: invalid credentials")
)

// LoginInput carries caller-supplied credentials and request metadata.
type LoginInput struct {
	Email         string
	Password      string
	IP            netip.Addr
	UserAgent     string
	CorrelationID string
}

// Authenticated represents a verified active user and their sorted active roles.
type Authenticated struct {
	UserID      string
	Email       string
	DisplayName string
	Roles       []string
}

// LoginService authenticates users with uniform error handling, equal-cost password checks,
// atomic per-account and per-IP throttling, and audit logging.
type LoginService struct {
	db     DB
	hasher *PasswordHasher
	keyed  *crypto.Hasher
	aud    *audit.Logger
	clock  Clock
	pol    ThrottlePolicy
	log    *slog.Logger
}

// NewLoginService constructs a LoginService with injected dependencies.
func NewLoginService(
	db DB,
	hasher *PasswordHasher,
	keyed *crypto.Hasher,
	aud *audit.Logger,
	clock Clock,
	pol ThrottlePolicy,
	log *slog.Logger,
) *LoginService {
	if clock == nil {
		clock = SystemClock{}
	}
	if log == nil {
		log = slog.Default()
	}
	return &LoginService{
		db:     db,
		hasher: hasher,
		keyed:  keyed,
		aud:    aud,
		clock:  clock,
		pol:    normalizeThrottlePolicy(pol),
		log:    log,
	}
}

// Login validates credentials, enforces account and IP lockouts, updates hashes when needed,
// and records audit events without revealing whether an account exists.
func (s *LoginService) Login(ctx context.Context, in LoginInput) (*Authenticated, error) {
	email, ok := normalizeLoginEmail(in.Email)
	if !ok || len(in.Password) < 1 || len(in.Password) > maxPasswordBytes {
		return nil, ErrInvalidInput
	}

	accountKey, ipKey, err := computeThrottleKeys(s.keyed, email, in.IP)
	if err != nil {
		return nil, err
	}

	now := s.clock.Now().UTC()

	// Pre-check throttle locks before any user lookup or Argon2id work.
	block, err := checkThrottleLocks(ctx, s.db, accountKey, ipKey, now)
	if err != nil {
		return nil, err
	}
	if block.blocked {
		s.auditBestEffort(ctx, audit.Event{
			ActorName:     "unknown",
			IP:            in.IP,
			UserAgent:     in.UserAgent,
			Action:        "auth.login.blocked",
			Resource:      "auth",
			Outcome:       audit.OutcomeDenied,
			CorrelationID: in.CorrelationID,
			Details: map[string]any{
				"scope":         block.scope,
				"retry_after_s": block.retrySecs,
			},
		})
		return nil, &TooManyAttemptsError{RetryAfter: block.retryAfter}
	}

	var (
		userID       string
		storedEmail  string
		displayName  string
		status       string
		passwordHash string
	)
	err = s.db.QueryRow(ctx, `
		SELECT u.id::text, u.email, u.display_name, u.status, COALESCE(c.password_hash, '')
		  FROM users u
		  LEFT JOIN credentials c ON c.user_id = u.id
		 WHERE u.email = $1
		   AND u.deleted_at IS NULL`,
		email,
	).Scan(&userID, &storedEmail, &displayName, &status, &passwordHash)

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// Match the computational cost of Verify so unknown accounts cannot be distinguished by timing.
			s.hasher.DummyVerify(ctx, in.Password)
			return nil, s.handleFailure(ctx, in, accountKey, ipKey, now, "", "unknown", "unknown_user")
		}
		return nil, fmt.Errorf("auth: looking up user: %w", err)
	}

	if status != "active" {
		s.hasher.DummyVerify(ctx, in.Password)
		return nil, s.handleFailure(ctx, in, accountKey, ipKey, now, userID, displayName, "inactive")
	}

	if passwordHash == "" {
		s.hasher.DummyVerify(ctx, in.Password)
		return nil, s.handleFailure(ctx, in, accountKey, ipKey, now, userID, displayName, "no_credential")
	}

	matched, needsRehash, err := s.hasher.Verify(ctx, in.Password, passwordHash)
	if err != nil {
		if errors.Is(err, ErrInvalidHash) {
			s.log.ErrorContext(ctx, "stored password hash is malformed", "user_id", userID)
			s.hasher.DummyVerify(ctx, in.Password)
			return nil, s.handleFailure(ctx, in, accountKey, ipKey, now, userID, displayName, "bad_hash")
		}
		return nil, fmt.Errorf("auth: verifying password: %w", err)
	}
	if !matched {
		return nil, s.handleFailure(ctx, in, accountKey, ipKey, now, userID, displayName, "bad_password")
	}

	// Success path: reset account throttle (leave IP throttle untouched).
	if err := clearAccountThrottle(ctx, s.db, accountKey); err != nil {
		return nil, err
	}

	if needsRehash {
		if newPHC, hashErr := s.hasher.Hash(ctx, in.Password); hashErr != nil {
			s.log.WarnContext(ctx, "password rehash computation failed", "user_id", userID, "error", hashErr.Error())
		} else if _, updErr := s.db.Exec(
			ctx,
			`UPDATE credentials SET password_hash = $1 WHERE user_id = $2`,
			newPHC,
			userID,
		); updErr != nil {
			s.log.WarnContext(ctx, "password rehash persistence failed", "user_id", userID, "error", updErr.Error())
		}
	}

	roles, err := s.loadActiveRoles(ctx, userID)
	if err != nil {
		return nil, err
	}

	// Fail closed if the success audit entry cannot be recorded.
	if s.aud != nil {
		if _, err := s.aud.Record(ctx, audit.Event{
			ActorID:       userID,
			ActorName:     displayName,
			IP:            in.IP,
			UserAgent:     in.UserAgent,
			Action:        "auth.login",
			Resource:      "auth",
			Outcome:       audit.OutcomeSuccess,
			CorrelationID: in.CorrelationID,
			Details: map[string]any{
				"roles": roles,
			},
		}); err != nil {
			return nil, fmt.Errorf("auth: recording login audit event: %w", err)
		}
	}

	return &Authenticated{
		UserID:      userID,
		Email:       storedEmail,
		DisplayName: displayName,
		Roles:       roles,
	}, nil
}

func (s *LoginService) handleFailure(
	ctx context.Context,
	in LoginInput,
	accountKey, ipKey []byte,
	now time.Time,
	actorID, actorName, reason string,
) error {
	if err := recordThrottleFailure(ctx, s.db, throttleKindAccount, accountKey, s.pol.AccountMaxFailures, s.pol, now); err != nil {
		s.log.ErrorContext(ctx, "failed to record account throttle", "error", err.Error())
	}
	if err := recordThrottleFailure(ctx, s.db, throttleKindIP, ipKey, s.pol.IPMaxFailures, s.pol, now); err != nil {
		s.log.ErrorContext(ctx, "failed to record ip throttle", "error", err.Error())
	}

	// Store only an 8-hex-char prefix of the HMAC account key, never raw unknown e-mails.
	ident := hex.EncodeToString(accountKey[:4])
	s.auditBestEffort(ctx, audit.Event{
		ActorID:       actorID,
		ActorName:     actorName,
		IP:            in.IP,
		UserAgent:     in.UserAgent,
		Action:        "auth.login.failed",
		Resource:      "auth",
		Outcome:       audit.OutcomeFailure,
		CorrelationID: in.CorrelationID,
		Details: map[string]any{
			"reason":     reason,
			"identifier": ident,
		},
	})

	return ErrInvalidCredentials
}

func (s *LoginService) auditBestEffort(ctx context.Context, ev audit.Event) {
	if s.aud == nil {
		return
	}
	if _, err := s.aud.Record(ctx, ev); err != nil {
		s.log.ErrorContext(ctx, "failed to record audit event", "action", ev.Action, "error", err.Error())
	}
}

func (s *LoginService) loadActiveRoles(ctx context.Context, userID string) ([]string, error) {
	rows, err := s.db.Query(ctx, `
		SELECT role
		  FROM role_assignments
		 WHERE user_id = $1
		   AND revoked_at IS NULL
		 ORDER BY role ASC`,
		userID,
	)
	if err != nil {
		return nil, fmt.Errorf("auth: loading active roles: %w", err)
	}
	defer rows.Close()

	var roles []string
	for rows.Next() {
		var r string
		if err := rows.Scan(&r); err != nil {
			return nil, fmt.Errorf("auth: scanning role: %w", err)
		}
		roles = append(roles, r)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("auth: iterating roles: %w", err)
	}
	slices.Sort(roles)
	return roles, nil
}

func normalizeLoginEmail(raw string) (string, bool) {
	email := strings.ToLower(strings.TrimSpace(raw))
	n := utf8.RuneCountInString(email)
	if n < minEmailLen || n > maxEmailLen || !strings.Contains(email, "@") {
		return "", false
	}
	return email, true
}
