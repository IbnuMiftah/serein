package users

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
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"serein/backend/internal/audit"
	"serein/backend/internal/auth"
	"serein/backend/internal/crypto"
	"serein/backend/internal/mfa"
)

const (
	resetTokenTTL       = 15 * time.Minute
	emailChangeCodeTTL  = 15 * time.Minute
	defaultMaxAttempts  = 5
	minEmailRunes       = 3
	maxEmailRunes       = 254
	maxDisplayNameRunes = 80
)

var (
	ErrInvalidInput       = errors.New("users: invalid input")
	ErrInvalidCredentials = errors.New("users: invalid credentials")
	ErrInvalidToken       = errors.New("users: invalid or expired token")
	ErrNotFound           = errors.New("users: not found")
	ErrConflict           = errors.New("users: conflict")
	ErrMFARequired        = errors.New("users: mfa required")
	ErrInvalidMFACode     = errors.New("users: invalid mfa code")
)

// PolicyViolationError wraps password policy violations on password reset or change.
type PolicyViolationError struct {
	Violations []auth.Violation
}

func (e *PolicyViolationError) Error() string {
	return "users: password does not meet policy requirements"
}

// AccountMailer sends password-reset tokens and email-change verification codes.
type AccountMailer interface {
	SendPasswordReset(ctx context.Context, toEmail, resetToken string) error
	SendEmailChangeCode(ctx context.Context, toEmail, code string) error
}

type txBeginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// Actor identifies the caller and request metadata for auditing.
type Actor struct {
	UserID        string
	DisplayName   string
	SessionID     string
	IP            netip.Addr
	UserAgent     string
	CorrelationID string
}

// Profile represents a user's self-service account profile.
type Profile struct {
	UserID      string
	Email       string
	DisplayName string
	Status      string
	MFAEnabled  bool
	Roles       []string
	CreatedAt   time.Time
}

// ActiveSession summarizes an active session for the user's sessions list (never includes tokens).
type ActiveSession struct {
	ID                string
	CreatedAt         time.Time
	LastSeenAt        time.Time
	AbsoluteExpiresAt time.Time
	IP                string
	UserAgent         string
	Device            string
	IsCurrent         bool
}

// ForgotPasswordInput starts an account recovery flow.
type ForgotPasswordInput struct {
	Email         string
	CaptchaToken  string
	IP            netip.Addr
	UserAgent     string
	CorrelationID string
}

// ResetPasswordInput completes a password reset using a single-use token (plus MFA if enrolled).
type ResetPasswordInput struct {
	Token         string
	NewPassword   string
	MFACode       string
	IP            netip.Addr
	UserAgent     string
	CorrelationID string
}

// ChangePasswordInput updates an authenticated user's password.
type ChangePasswordInput struct {
	Actor           Actor
	CurrentPassword string
	NewPassword     string
	MFACode         string
}

// Service implements account recovery, password change, profile, email change, and session listing.
type Service struct {
	db       auth.DB
	hasher   *auth.PasswordHasher
	policy   *auth.PasswordPolicy
	keyed    *crypto.Hasher
	sessions *auth.SessionService
	mfaSvc   *mfa.Service
	captcha  auth.CaptchaVerifier
	mailer   AccountMailer
	aud      *audit.Logger
	clock    auth.Clock
	log      *slog.Logger
}

// NewService constructs a users.Service with injected dependencies.
func NewService(
	db auth.DB,
	hasher *auth.PasswordHasher,
	policy *auth.PasswordPolicy,
	keyed *crypto.Hasher,
	sessions *auth.SessionService,
	mfaSvc *mfa.Service,
	captcha auth.CaptchaVerifier,
	mailer AccountMailer,
	aud *audit.Logger,
	clock auth.Clock,
	log *slog.Logger,
) *Service {
	if clock == nil {
		clock = auth.SystemClock{}
	}
	if log == nil {
		log = slog.Default()
	}
	if policy == nil {
		policy = &auth.PasswordPolicy{
			MinLen: 12,
			MaxLen: 128,
			Breach: auth.NewOfflineChecker(),
		}
	}
	return &Service{
		db:       db,
		hasher:   hasher,
		policy:   policy,
		keyed:    keyed,
		sessions: sessions,
		mfaSvc:   mfaSvc,
		captcha:  captcha,
		mailer:   mailer,
		aud:      aud,
		clock:    clock,
		log:      log,
	}
}

// RequestPasswordReset initiates password recovery.
// Always returns nil for valid inputs regardless of whether the email exists (no enumeration).
func (s *Service) RequestPasswordReset(ctx context.Context, in ForgotPasswordInput) error {
	email, ok := normalizeEmail(in.Email)
	if !ok {
		return ErrInvalidInput
	}
	if s.captcha != nil {
		if err := s.captcha.Verify(ctx, in.CaptchaToken, in.IP); err != nil {
			return err
		}
	}

	ident, err := shortIdent(s.keyed, email)
	if err != nil {
		return err
	}

	var (
		userID      string
		displayName string
		status      string
	)
	err = s.db.QueryRow(ctx, `
		SELECT id::text, display_name, status
		  FROM users
		 WHERE email = $1
		   AND deleted_at IS NULL`,
		email,
	).Scan(&userID, &displayName, &status)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			s.hasher.DummyVerify(ctx, "dummy-reset-equal-work")
			s.auditBestEffort(ctx, audit.Event{
				ActorName:     "unknown",
				IP:            in.IP,
				UserAgent:     in.UserAgent,
				Action:        "auth.password.forgot",
				Resource:      "auth",
				Outcome:       audit.OutcomeDenied,
				CorrelationID: in.CorrelationID,
				Details: map[string]any{
					"reason":     "unknown_or_inactive",
					"identifier": ident,
				},
			})
			return nil
		}
		return fmt.Errorf("users: looking up account for reset: %w", err)
	}

	if status != "active" {
		s.hasher.DummyVerify(ctx, "dummy-reset-equal-work")
		s.auditBestEffort(ctx, audit.Event{
			ActorID:       userID,
			ActorName:     displayName,
			IP:            in.IP,
			UserAgent:     in.UserAgent,
			Action:        "auth.password.forgot",
			Resource:      "auth",
			Outcome:       audit.OutcomeDenied,
			CorrelationID: in.CorrelationID,
			Details: map[string]any{
				"reason":     "inactive",
				"identifier": ident,
			},
		})
		return nil
	}

	token, err := crypto.RandomToken(32)
	if err != nil {
		return fmt.Errorf("users: generating reset token: %w", err)
	}
	tokenHash, err := s.keyed.SumString(crypto.PurposeResetToken, token)
	if err != nil {
		return fmt.Errorf("users: hashing reset token: %w", err)
	}

	tx, err := beginTx(ctx, s.db)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	now := s.clock.Now().UTC()
	if _, err := tx.Exec(ctx, `
		UPDATE verification_codes
		   SET consumed_at = $2::timestamptz
		 WHERE user_id = $1::uuid
		   AND purpose = 'password_reset'
		   AND consumed_at IS NULL`,
		userID,
		now,
	); err != nil {
		return fmt.Errorf("users: invalidating old reset tokens: %w", err)
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO verification_codes (user_id, purpose, code_hash, attempts, max_attempts, created_at, expires_at)
		VALUES ($1::uuid, 'password_reset', $2, 0, $3, $4::timestamptz, $5::timestamptz)`,
		userID,
		tokenHash,
		defaultMaxAttempts,
		now,
		now.Add(resetTokenTTL),
	); err != nil {
		return fmt.Errorf("users: storing reset token: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("users: committing reset token: %w", err)
	}

	if s.mailer != nil {
		if err := s.mailer.SendPasswordReset(ctx, email, token); err != nil {
			s.log.WarnContext(ctx, "failed to send password reset email", "user_id", userID)
			return fmt.Errorf("users: sending password reset email: %w", err)
		}
	}

	s.auditBestEffort(ctx, audit.Event{
		ActorID:       userID,
		ActorName:     displayName,
		IP:            in.IP,
		UserAgent:     in.UserAgent,
		Action:        "auth.password.forgot",
		Resource:      "user:" + userID,
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: in.CorrelationID,
	})
	return nil
}

// ConfirmPasswordReset verifies the single-use reset token (and MFA when enrolled),
// enforces password policy, updates the password hash, and revokes all active sessions.
func (s *Service) ConfirmPasswordReset(ctx context.Context, in ResetPasswordInput) error {
	rawToken := strings.TrimSpace(in.Token)
	if len(rawToken) < 16 || len(rawToken) > 256 {
		return ErrInvalidToken
	}

	tokenHash, err := s.keyed.SumString(crypto.PurposeResetToken, rawToken)
	if err != nil {
		return fmt.Errorf("users: hashing reset token: %w", err)
	}

	tx, err := beginTx(ctx, s.db)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var (
		codeID      string
		userID      string
		email       string
		displayName string
		status      string
		expiresAt   time.Time
		consumedAt  *time.Time
	)
	err = tx.QueryRow(ctx, `
		SELECT vc.id::text, u.id::text, u.email, u.display_name, u.status, vc.expires_at, vc.consumed_at
		  FROM verification_codes vc
		  JOIN users u ON u.id = vc.user_id
		 WHERE vc.purpose = 'password_reset'
		   AND vc.code_hash = $1
		   AND u.deleted_at IS NULL
		 FOR UPDATE OF vc`,
		tokenHash,
	).Scan(&codeID, &userID, &email, &displayName, &status, &expiresAt, &consumedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrInvalidToken
		}
		return fmt.Errorf("users: loading reset token: %w", err)
	}

	now := s.clock.Now().UTC()
	if consumedAt != nil || !now.Before(expiresAt) || status != "active" {
		return ErrInvalidToken
	}

	// Enforce MFA step-up when enrolled without consuming the reset token on failure.
	if err := s.requireMFAIfEnabled(ctx, Actor{
		UserID:        userID,
		DisplayName:   displayName,
		IP:            in.IP,
		UserAgent:     in.UserAgent,
		CorrelationID: in.CorrelationID,
	}, in.MFACode); err != nil {
		return err
	}

	violations, err := s.policy.Check(ctx, auth.PolicyInput{
		Password:    in.NewPassword,
		Email:       email,
		DisplayName: displayName,
	})
	if err != nil {
		return fmt.Errorf("users: checking password policy: %w", err)
	}
	if len(violations) > 0 {
		return &PolicyViolationError{Violations: violations}
	}

	newPHC, err := s.hasher.Hash(ctx, in.NewPassword)
	if err != nil {
		return fmt.Errorf("users: hashing new password: %w", err)
	}

	if _, err := tx.Exec(ctx, `
		UPDATE verification_codes
		   SET consumed_at = $2::timestamptz
		 WHERE id = $1::uuid`,
		codeID,
		now,
	); err != nil {
		return fmt.Errorf("users: consuming reset token: %w", err)
	}

	if _, err := tx.Exec(ctx, `
		UPDATE credentials
		   SET password_hash = $2,
		       password_changed_at = $3::timestamptz
		 WHERE user_id = $1::uuid`,
		userID,
		newPHC,
		now,
	); err != nil {
		return fmt.Errorf("users: updating credentials: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("users: committing password reset: %w", err)
	}

	// Revoke all active sessions so any stolen session dies immediately.
	revokedCount := 0
	if s.sessions != nil {
		n, revErr := s.sessions.RevokeAll(ctx, userID, auth.RevokeReasonPasswordReset)
		if revErr != nil {
			s.log.ErrorContext(ctx, "failed to revoke sessions on password reset", "user_id", userID, "error", revErr.Error())
		} else {
			revokedCount = n
		}
	}

	s.auditBestEffort(ctx, audit.Event{
		ActorID:       userID,
		ActorName:     displayName,
		IP:            in.IP,
		UserAgent:     in.UserAgent,
		Action:        "auth.password.reset",
		Resource:      "user:" + userID,
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: in.CorrelationID,
		Details: map[string]any{
			"sessions_revoked": revokedCount,
		},
	})
	return nil
}

// ChangePassword verifies the current password (and MFA if enrolled), enforces password policy,
// updates credentials, and revokes all other sessions.
func (s *Service) ChangePassword(ctx context.Context, in ChangePasswordInput) error {
	if in.Actor.UserID == "" || in.CurrentPassword == "" {
		return ErrInvalidInput
	}

	var (
		email       string
		displayName string
		currentHash string
	)
	err := s.db.QueryRow(ctx, `
		SELECT u.email, u.display_name, c.password_hash
		  FROM users u
		  JOIN credentials c ON c.user_id = u.id
		 WHERE u.id = $1::uuid
		   AND u.status = 'active'
		   AND u.deleted_at IS NULL`,
		in.Actor.UserID,
	).Scan(&email, &displayName, &currentHash)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrInvalidCredentials
		}
		return fmt.Errorf("users: loading credentials: %w", err)
	}

	matched, _, err := s.hasher.Verify(ctx, in.CurrentPassword, currentHash)
	if err != nil || !matched {
		s.auditBestEffort(ctx, audit.Event{
			ActorID:       in.Actor.UserID,
			ActorName:     displayName,
			IP:            in.Actor.IP,
			UserAgent:     in.Actor.UserAgent,
			Action:        "account.password.change",
			Resource:      "user:" + in.Actor.UserID,
			Outcome:       audit.OutcomeFailure,
			CorrelationID: in.Actor.CorrelationID,
			Details:       map[string]any{"reason": "bad_current_password"},
		})
		return ErrInvalidCredentials
	}

	if err := s.requireMFAIfEnabled(ctx, in.Actor, in.MFACode); err != nil {
		return err
	}

	violations, err := s.policy.Check(ctx, auth.PolicyInput{
		Password:    in.NewPassword,
		Email:       email,
		DisplayName: displayName,
	})
	if err != nil {
		return fmt.Errorf("users: checking password policy: %w", err)
	}
	if len(violations) > 0 {
		return &PolicyViolationError{Violations: violations}
	}

	newPHC, err := s.hasher.Hash(ctx, in.NewPassword)
	if err != nil {
		return fmt.Errorf("users: hashing new password: %w", err)
	}

	now := s.clock.Now().UTC()
	if _, err := s.db.Exec(ctx, `
		UPDATE credentials
		   SET password_hash = $2,
		       password_changed_at = $3::timestamptz
		 WHERE user_id = $1::uuid`,
		in.Actor.UserID,
		newPHC,
		now,
	); err != nil {
		return fmt.Errorf("users: updating password: %w", err)
	}

	revokedCount := 0
	if s.sessions != nil {
		var revErr error
		if in.Actor.SessionID != "" {
			revokedCount, revErr = s.sessions.RevokeOthers(ctx, in.Actor.UserID, in.Actor.SessionID)
		} else {
			revokedCount, revErr = s.sessions.RevokeAll(ctx, in.Actor.UserID, auth.RevokeReasonPasswordChange)
		}
		if revErr != nil {
			s.log.ErrorContext(ctx, "failed to revoke sessions on password change", "user_id", in.Actor.UserID, "error", revErr.Error())
		}
	}

	s.auditBestEffort(ctx, audit.Event{
		ActorID:       in.Actor.UserID,
		ActorName:     displayName,
		IP:            in.Actor.IP,
		UserAgent:     in.Actor.UserAgent,
		Action:        "account.password.change",
		Resource:      "user:" + in.Actor.UserID,
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: in.Actor.CorrelationID,
		Details: map[string]any{
			"sessions_revoked": revokedCount,
		},
	})
	return nil
}

// GetProfile loads the authenticated user's profile, active roles, and MFA status.
func (s *Service) GetProfile(ctx context.Context, userID string) (Profile, error) {
	var p Profile
	err := s.db.QueryRow(ctx, `
		SELECT id::text, email, display_name, status, created_at
		  FROM users
		 WHERE id = $1::uuid
		   AND deleted_at IS NULL`,
		userID,
	).Scan(&p.UserID, &p.Email, &p.DisplayName, &p.Status, &p.CreatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Profile{}, ErrNotFound
		}
		return Profile{}, fmt.Errorf("users: loading profile: %w", err)
	}

	rows, err := s.db.Query(ctx, `
		SELECT role FROM role_assignments
		 WHERE user_id = $1::uuid AND revoked_at IS NULL
		 ORDER BY role ASC`,
		userID,
	)
	if err != nil {
		return Profile{}, fmt.Errorf("users: loading profile roles: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var r string
		if err := rows.Scan(&r); err != nil {
			return Profile{}, fmt.Errorf("users: scanning role: %w", err)
		}
		p.Roles = append(p.Roles, r)
	}
	if err := rows.Err(); err != nil {
		return Profile{}, fmt.Errorf("users: iterating roles: %w", err)
	}
	slices.Sort(p.Roles)

	if s.mfaSvc != nil {
		enabled, err := s.mfaSvc.IsEnabled(ctx, userID)
		if err != nil {
			return Profile{}, err
		}
		p.MFAEnabled = enabled
	}
	return p, nil
}

// UpdateProfile updates the user's display name after validating length and rejecting control characters.
func (s *Service) UpdateProfile(ctx context.Context, actor Actor, newDisplayName string) (Profile, error) {
	name := strings.TrimSpace(newDisplayName)
	n := utf8.RuneCountInString(name)
	if n < 1 || n > maxDisplayNameRunes {
		return Profile{}, ErrInvalidInput
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return Profile{}, ErrInvalidInput
		}
	}

	now := s.clock.Now().UTC()
	tag, err := s.db.Exec(ctx, `
		UPDATE users
		   SET display_name = $2,
		       updated_at = $3::timestamptz
		 WHERE id = $1::uuid
		   AND deleted_at IS NULL`,
		actor.UserID,
		name,
		now,
	)
	if err != nil {
		return Profile{}, fmt.Errorf("users: updating display name: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return Profile{}, ErrNotFound
	}

	s.auditBestEffort(ctx, audit.Event{
		ActorID:       actor.UserID,
		ActorName:     name,
		IP:            actor.IP,
		UserAgent:     actor.UserAgent,
		Action:        "account.profile.update",
		Resource:      "user:" + actor.UserID,
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: actor.CorrelationID,
	})
	return s.GetProfile(ctx, actor.UserID)
}

// StartEmailChange requires re-authentication and sends a 6-digit verification code to newEmail.
// The account's email is NOT changed until ConfirmEmailChange succeeds.
func (s *Service) StartEmailChange(ctx context.Context, actor Actor, currentPassword, newEmailRaw string) error {
	newEmail, ok := normalizeEmail(newEmailRaw)
	if !ok || currentPassword == "" {
		return ErrInvalidInput
	}

	var (
		currentEmail string
		displayName  string
		currentHash  string
	)
	err := s.db.QueryRow(ctx, `
		SELECT u.email, u.display_name, c.password_hash
		  FROM users u
		  JOIN credentials c ON c.user_id = u.id
		 WHERE u.id = $1::uuid
		   AND u.status = 'active'
		   AND u.deleted_at IS NULL`,
		actor.UserID,
	).Scan(&currentEmail, &displayName, &currentHash)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrInvalidCredentials
		}
		return fmt.Errorf("users: loading account for email change: %w", err)
	}

	matched, _, err := s.hasher.Verify(ctx, currentPassword, currentHash)
	if err != nil || !matched {
		return ErrInvalidCredentials
	}
	if newEmail == currentEmail {
		return ErrInvalidInput
	}

	var taken bool
	if err := s.db.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM users WHERE email = $1 AND deleted_at IS NULL
		)`,
		newEmail,
	).Scan(&taken); err != nil {
		return fmt.Errorf("users: checking new email availability: %w", err)
	}
	if taken {
		return ErrConflict
	}

	code, err := crypto.NumericCode(6)
	if err != nil {
		return fmt.Errorf("users: generating email change code: %w", err)
	}
	codeHash, err := s.keyed.SumString(crypto.PurposeVerifyCode, code)
	if err != nil {
		return fmt.Errorf("users: hashing email change code: %w", err)
	}

	tx, err := beginTx(ctx, s.db)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	now := s.clock.Now().UTC()
	if _, err := tx.Exec(ctx, `
		UPDATE verification_codes
		   SET consumed_at = $2::timestamptz
		 WHERE user_id = $1::uuid
		   AND purpose = 'email_change'
		   AND consumed_at IS NULL`,
		actor.UserID,
		now,
	); err != nil {
		return fmt.Errorf("users: invalidating old email change codes: %w", err)
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO verification_codes (user_id, purpose, code_hash, attempts, max_attempts, new_email, created_at, expires_at)
		VALUES ($1::uuid, 'email_change', $2, 0, $3, $4, $5::timestamptz, $6::timestamptz)`,
		actor.UserID,
		codeHash,
		defaultMaxAttempts,
		newEmail,
		now,
		now.Add(emailChangeCodeTTL),
	); err != nil {
		return fmt.Errorf("users: storing email change code: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("users: committing email change start: %w", err)
	}

	if s.mailer != nil {
		if err := s.mailer.SendEmailChangeCode(ctx, newEmail, code); err != nil {
			s.log.WarnContext(ctx, "failed to send email change code", "user_id", actor.UserID)
			return fmt.Errorf("users: sending email change code: %w", err)
		}
	}

	s.auditBestEffort(ctx, audit.Event{
		ActorID:       actor.UserID,
		ActorName:     displayName,
		IP:            actor.IP,
		UserAgent:     actor.UserAgent,
		Action:        "account.email.change.start",
		Resource:      "user:" + actor.UserID,
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: actor.CorrelationID,
	})
	return nil
}

// ConfirmEmailChange validates the 6-digit code in constant time and applies the new email address.
func (s *Service) ConfirmEmailChange(ctx context.Context, actor Actor, code string) (string, error) {
	code = strings.TrimSpace(code)
	if len(code) != 6 {
		return "", ErrInvalidToken
	}
	for i := 0; i < len(code); i++ {
		if code[i] < '0' || code[i] > '9' {
			return "", ErrInvalidToken
		}
	}

	digest, err := s.keyed.SumString(crypto.PurposeVerifyCode, code)
	if err != nil {
		return "", fmt.Errorf("users: hashing verification code: %w", err)
	}

	tx, err := beginTx(ctx, s.db)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var (
		codeID      string
		storedHash  []byte
		attempts    int
		maxAttempts int
		newEmail    string
		expiresAt   time.Time
	)
	err = tx.QueryRow(ctx, `
		SELECT id::text, code_hash, attempts, max_attempts, new_email, expires_at
		  FROM verification_codes
		 WHERE user_id = $1::uuid
		   AND purpose = 'email_change'
		   AND consumed_at IS NULL
		 ORDER BY created_at DESC
		 LIMIT 1
		 FOR UPDATE`,
		actor.UserID,
	).Scan(&codeID, &storedHash, &attempts, &maxAttempts, &newEmail, &expiresAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", ErrInvalidToken
		}
		return "", fmt.Errorf("users: loading email change code: %w", err)
	}

	now := s.clock.Now().UTC()
	if !now.Before(expiresAt) || attempts >= maxAttempts {
		return "", ErrInvalidToken
	}

	if !crypto.Equal(digest, storedHash) {
		if _, err := tx.Exec(ctx, `UPDATE verification_codes SET attempts = attempts + 1 WHERE id = $1::uuid`, codeID); err != nil {
			return "", fmt.Errorf("users: incrementing email change attempts: %w", err)
		}
		if err := tx.Commit(ctx); err != nil {
			return "", fmt.Errorf("users: committing attempt increment: %w", err)
		}
		return "", ErrInvalidToken
	}

	if _, err := tx.Exec(ctx, `
		UPDATE verification_codes
		   SET consumed_at = $2::timestamptz
		 WHERE id = $1::uuid`,
		codeID,
		now,
	); err != nil {
		return "", fmt.Errorf("users: consuming email change code: %w", err)
	}

	if _, err := tx.Exec(ctx, `
		UPDATE users
		   SET email = $2,
		       email_verified_at = $3::timestamptz,
		       updated_at = $3::timestamptz
		 WHERE id = $1::uuid
		   AND deleted_at IS NULL`,
		actor.UserID,
		newEmail,
		now,
	); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return "", ErrConflict
		}
		return "", fmt.Errorf("users: updating email: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return "", fmt.Errorf("users: committing email change: %w", err)
	}

	s.auditBestEffort(ctx, audit.Event{
		ActorID:       actor.UserID,
		ActorName:     actorName(actor.DisplayName),
		IP:            actor.IP,
		UserAgent:     actor.UserAgent,
		Action:        "account.email.change.confirm",
		Resource:      "user:" + actor.UserID,
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: actor.CorrelationID,
	})
	return newEmail, nil
}

// ListSessions returns all active, non-expired sessions owned by userID.
func (s *Service) ListSessions(ctx context.Context, userID, currentSessionID string) ([]ActiveSession, error) {
	now := s.clock.Now().UTC()
	rows, err := s.db.Query(ctx, `
		SELECT id::text, created_at, last_seen_at, absolute_expires_at,
		       COALESCE(host(ip), ''), COALESCE(user_agent, ''), COALESCE(device, '')
		  FROM sessions
		 WHERE user_id = $1::uuid
		   AND revoked_at IS NULL
		   AND absolute_expires_at > $2::timestamptz
		 ORDER BY last_seen_at DESC`,
		userID,
		now,
	)
	if err != nil {
		return nil, fmt.Errorf("users: listing sessions: %w", err)
	}
	defer rows.Close()

	var out []ActiveSession
	for rows.Next() {
		var sess ActiveSession
		if err := rows.Scan(
			&sess.ID,
			&sess.CreatedAt,
			&sess.LastSeenAt,
			&sess.AbsoluteExpiresAt,
			&sess.IP,
			&sess.UserAgent,
			&sess.Device,
		); err != nil {
			return nil, fmt.Errorf("users: scanning session: %w", err)
		}
		sess.IsCurrent = sess.ID == currentSessionID
		out = append(out, sess)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("users: iterating sessions: %w", err)
	}
	return out, nil
}

// RevokeSession revokes a single session owned by actor.UserID (prevents cross-user IDOR).
func (s *Service) RevokeSession(ctx context.Context, actor Actor, sessionID string) error {
	now := s.clock.Now().UTC()
	tag, err := s.db.Exec(ctx, `
		UPDATE sessions
		   SET revoked_at = $3::timestamptz,
		       revoked_reason = 'logout'
		 WHERE id = $1::uuid
		   AND user_id = $2::uuid
		   AND revoked_at IS NULL`,
		sessionID,
		actor.UserID,
		now,
	)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "22P02" {
			return ErrNotFound
		}
		return fmt.Errorf("users: revoking session: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}

	s.auditBestEffort(ctx, audit.Event{
		ActorID:       actor.UserID,
		ActorName:     actorName(actor.DisplayName),
		IP:            actor.IP,
		UserAgent:     actor.UserAgent,
		Action:        "account.session.revoke",
		Resource:      "session:" + sessionID,
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: actor.CorrelationID,
	})
	return nil
}

// RevokeOtherSessions revokes every active session of actor.UserID except currentSessionID.
func (s *Service) RevokeOtherSessions(ctx context.Context, actor Actor, currentSessionID string) (int, error) {
	if s.sessions == nil {
		return 0, errors.New("users: session service not configured")
	}
	n, err := s.sessions.RevokeOthers(ctx, actor.UserID, currentSessionID)
	if err != nil {
		return 0, err
	}
	s.auditBestEffort(ctx, audit.Event{
		ActorID:       actor.UserID,
		ActorName:     actorName(actor.DisplayName),
		IP:            actor.IP,
		UserAgent:     actor.UserAgent,
		Action:        "account.session.revoke_others",
		Resource:      "user:" + actor.UserID,
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: actor.CorrelationID,
		Details:       map[string]any{"sessions_revoked": n},
	})
	return n, nil
}

func (s *Service) requireMFAIfEnabled(ctx context.Context, actor Actor, code string) error {
	if s.mfaSvc == nil {
		return nil
	}
	enabled, err := s.mfaSvc.IsEnabled(ctx, actor.UserID)
	if err != nil {
		return err
	}
	if !enabled {
		return nil
	}
	code = strings.TrimSpace(code)
	if code == "" {
		return ErrMFARequired
	}
	mfaActor := mfa.Actor{
		UserID:        actor.UserID,
		DisplayName:   actor.DisplayName,
		IP:            actor.IP,
		UserAgent:     actor.UserAgent,
		CorrelationID: actor.CorrelationID,
	}
	if err := s.mfaSvc.VerifyTOTP(ctx, mfaActor, code); err == nil {
		return nil
	}
	if err := s.mfaSvc.VerifyBackupCode(ctx, mfaActor, code); err == nil {
		return nil
	}
	return ErrInvalidMFACode
}

func beginTx(ctx context.Context, db auth.DB) (pgx.Tx, error) {
	tb, ok := db.(txBeginner)
	if !ok {
		return nil, errors.New("users: database does not support transactions")
	}
	tx, err := tb.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("users: starting transaction: %w", err)
	}
	return tx, nil
}

func normalizeEmail(raw string) (string, bool) {
	em := strings.ToLower(strings.TrimSpace(raw))
	n := utf8.RuneCountInString(em)
	if n < minEmailRunes || n > maxEmailRunes || !strings.Contains(em, "@") {
		return "", false
	}
	return em, true
}

func shortIdent(keyed *crypto.Hasher, email string) (string, error) {
	sum, err := keyed.SumString(crypto.PurposeLoginThrottle, "account:"+email)
	if err != nil {
		return "", fmt.Errorf("users: hashing identifier: %w", err)
	}
	return hex.EncodeToString(sum[:4]), nil
}

func actorName(name string) string {
	if name == "" {
		return "unknown"
	}
	return name
}

func (s *Service) auditBestEffort(ctx context.Context, ev audit.Event) {
	if s.aud == nil {
		return
	}
	if _, err := s.aud.Record(ctx, ev); err != nil {
		s.log.ErrorContext(ctx, "failed to record users audit event", "action", ev.Action, "error", err.Error())
	}
}
