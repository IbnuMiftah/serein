package auth

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"serein/backend/internal/audit"
	"serein/backend/internal/crypto"
)

const (
	verifyCodeDigits      = 6
	verifyCodeTTL         = 10 * time.Minute
	verifyCodeMaxAttempts = 5
	maxDisplayNameRunes   = 80
	maxPolicyVersionRunes = 40
)

// ErrInvalidVerifyCode is returned for any verification failure (wrong, expired, consumed,
// attempt-exhausted, or unknown account) so callers cannot distinguish causes.
var ErrInvalidVerifyCode = errors.New("auth: invalid verification code")

// PolicyViolationError reports one or more password policy violations without exposing the password.
type PolicyViolationError struct {
	Violations []Violation
}

func (e *PolicyViolationError) Error() string {
	return "auth: password does not meet policy requirements"
}

// RegisterInput carries caller-supplied registration fields and request metadata.
type RegisterInput struct {
	Email         string
	DisplayName   string
	Password      string
	PolicyVersion string
	CaptchaToken  string
	IP            netip.Addr
	UserAgent     string
	CorrelationID string
}

// VerifyEmailInput carries caller-supplied email verification inputs.
type VerifyEmailInput struct {
	Email         string
	Code          string
	IP            netip.Addr
	UserAgent     string
	CorrelationID string
}

// ResendVerificationInput carries caller-supplied inputs to resend a verification code.
type ResendVerificationInput struct {
	Email         string
	CaptchaToken  string
	IP            netip.Addr
	UserAgent     string
	CorrelationID string
}

// RegisterService handles user registration, email OTP verification, and code resends.
type RegisterService struct {
	db      DB
	hasher  *PasswordHasher
	policy  *PasswordPolicy
	keyed   *crypto.Hasher
	captcha CaptchaVerifier
	mailer  Mailer
	aud     *audit.Logger
	clock   Clock
	log     *slog.Logger
}

// NewRegisterService constructs a RegisterService with injected dependencies.
func NewRegisterService(
	db DB,
	hasher *PasswordHasher,
	policy *PasswordPolicy,
	keyed *crypto.Hasher,
	captcha CaptchaVerifier,
	mailer Mailer,
	aud *audit.Logger,
	clock Clock,
	log *slog.Logger,
) *RegisterService {
	if clock == nil {
		clock = SystemClock{}
	}
	if log == nil {
		log = slog.Default()
	}
	if policy == nil {
		policy = &PasswordPolicy{
			MinLen: defaultPolicyMinLen,
			MaxLen: defaultPolicyMaxLen,
			Breach: &FallbackChecker{
				Primary:  &HIBPChecker{},
				Fallback: NewOfflineChecker(),
				Log:      log,
			},
		}
	}
	return &RegisterService{
		db:      db,
		hasher:  hasher,
		policy:  policy,
		keyed:   keyed,
		captcha: captcha,
		mailer:  mailer,
		aud:     aud,
		clock:   clock,
		log:     log,
	}
}

// Register validates inputs, verifies CAPTCHA, checks password policy, and creates a pending
// account with an initial member role, policy acceptance record, and hashed 6-digit OTP.
// Existing active or pending accounts receive nil (identical 202 response) after equal-cost work.
func (s *RegisterService) Register(ctx context.Context, in RegisterInput) error {
	email, ok := normalizeRegisterEmail(in.Email)
	if !ok {
		return ErrInvalidInput
	}
	displayName, ok := normalizeBoundedText(in.DisplayName, maxDisplayNameRunes)
	if !ok {
		return ErrInvalidInput
	}
	policyVersion, ok := normalizeBoundedText(in.PolicyVersion, maxPolicyVersionRunes)
	if !ok {
		return ErrInvalidInput
	}

	if s.captcha == nil || strings.TrimSpace(in.CaptchaToken) == "" {
		return ErrCaptchaFailed
	}
	if err := s.captcha.Verify(ctx, in.CaptchaToken, in.IP); err != nil {
		return ErrCaptchaFailed
	}

	violations, err := s.policy.Check(ctx, PolicyInput{
		Password:    in.Password,
		Email:       email,
		DisplayName: displayName,
	})
	if err != nil {
		return fmt.Errorf("auth: checking password policy: %w", err)
	}
	if len(violations) > 0 {
		return &PolicyViolationError{Violations: violations}
	}

	ident, err := shortEmailIdent(s.keyed, email)
	if err != nil {
		return err
	}

	var existingID string
	err = s.db.QueryRow(ctx, `
		SELECT id::text
		  FROM users
		 WHERE email = $1
		   AND deleted_at IS NULL`,
		email,
	).Scan(&existingID)
	if err == nil {
		// Match password-hashing cost so existing emails cannot be enumerated by timing.
		s.hasher.DummyVerify(ctx, in.Password)
		s.auditBestEffort(ctx, audit.Event{
			ActorName:     "unknown",
			IP:            in.IP,
			UserAgent:     in.UserAgent,
			Action:        "auth.register",
			Resource:      "auth",
			Outcome:       audit.OutcomeDenied,
			CorrelationID: in.CorrelationID,
			Details: map[string]any{
				"reason":     "already_exists",
				"identifier": ident,
			},
		})
		return nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("auth: checking existing email: %w", err)
	}

	phc, err := s.hasher.Hash(ctx, in.Password)
	if err != nil {
		return fmt.Errorf("auth: hashing password: %w", err)
	}

	code, err := crypto.NumericCode(verifyCodeDigits)
	if err != nil {
		return fmt.Errorf("auth: generating verification code: %w", err)
	}
	codeHash, err := s.keyed.SumString(crypto.PurposeVerifyCode, code)
	if err != nil {
		return fmt.Errorf("auth: hashing verification code: %w", err)
	}

	tx, err := beginRegisterTx(ctx, s.db)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	now := s.clock.Now().UTC()
	expiresAt := now.Add(verifyCodeTTL)
	ipStr := registerIPString(in.IP)

	var userID string
	err = tx.QueryRow(ctx, `
		INSERT INTO users (email, display_name, status, created_at, updated_at)
		VALUES ($1, $2, 'pending', $3, $3)
		RETURNING id::text`,
		email,
		displayName,
		now,
	).Scan(&userID)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			// Concurrent registration for the same email: fail closed as no-op 202.
			s.auditBestEffort(ctx, audit.Event{
				ActorName:     "unknown",
				IP:            in.IP,
				UserAgent:     in.UserAgent,
				Action:        "auth.register",
				Resource:      "auth",
				Outcome:       audit.OutcomeDenied,
				CorrelationID: in.CorrelationID,
				Details: map[string]any{
					"reason":     "already_exists",
					"identifier": ident,
				},
			})
			return nil
		}
		return fmt.Errorf("auth: creating user: %w", err)
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO credentials (user_id, password_hash, password_changed_at)
		VALUES ($1::uuid, $2, $3)`,
		userID,
		phc,
		now,
	); err != nil {
		return fmt.Errorf("auth: storing credentials: %w", err)
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO role_assignments (user_id, role, granted_at)
		VALUES ($1::uuid, 'member', $2)`,
		userID,
		now,
	); err != nil {
		return fmt.Errorf("auth: assigning member role: %w", err)
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO policy_acceptances (user_id, policy_version, accepted_at, ip)
		VALUES ($1::uuid, $2, $3, NULLIF($4::text, '')::inet)`,
		userID,
		policyVersion,
		now,
		ipStr,
	); err != nil {
		return fmt.Errorf("auth: recording policy acceptance: %w", err)
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO verification_codes (user_id, purpose, code_hash, attempts, max_attempts, created_at, expires_at)
		VALUES ($1::uuid, 'email_verify', $2, 0, $3, $4, $5)`,
		userID,
		codeHash,
		verifyCodeMaxAttempts,
		now,
		expiresAt,
	); err != nil {
		return fmt.Errorf("auth: storing verification code: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("auth: committing registration: %w", err)
	}

	if s.aud != nil {
		if _, err := s.aud.Record(ctx, audit.Event{
			ActorID:       userID,
			ActorName:     displayName,
			IP:            in.IP,
			UserAgent:     in.UserAgent,
			Action:        "auth.register",
			Resource:      "user:" + userID,
			Outcome:       audit.OutcomeSuccess,
			CorrelationID: in.CorrelationID,
			Details: map[string]any{
				"policy_version": policyVersion,
			},
		}); err != nil {
			s.log.ErrorContext(ctx, "failed to record registration audit event", "user_id", userID, "error", err.Error())
		}
	}

	if s.mailer != nil {
		if err := s.mailer.SendVerificationCode(ctx, email, code); err != nil {
			s.log.WarnContext(ctx, "failed to send verification email", "user_id", userID)
			return fmt.Errorf("auth: sending verification code: %w", err)
		}
	}

	return nil
}

// VerifyEmail validates the 6-digit OTP for a pending account, enforces expiry and attempt limits,
// and activates the account inside a single transaction.
func (s *RegisterService) VerifyEmail(ctx context.Context, in VerifyEmailInput) error {
	email, ok := normalizeRegisterEmail(in.Email)
	if !ok {
		return ErrInvalidInput
	}
	code := strings.TrimSpace(in.Code)
	if !isSixDigitCode(code) {
		return ErrInvalidInput
	}

	ident, err := shortEmailIdent(s.keyed, email)
	if err != nil {
		return err
	}

	tx, err := beginRegisterTx(ctx, s.db)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var (
		userID      string
		displayName string
		status      string
		vcID        string
		codeHash    []byte
		attempts    int
		maxAttempts int
		expiresAt   time.Time
	)
	err = tx.QueryRow(ctx, `
		SELECT u.id::text, u.display_name, u.status,
		       vc.id::text, vc.code_hash, vc.attempts, vc.max_attempts, vc.expires_at
		  FROM users u
		  JOIN verification_codes vc ON vc.user_id = u.id
		 WHERE u.email = $1
		   AND u.deleted_at IS NULL
		   AND vc.purpose = 'email_verify'
		   AND vc.consumed_at IS NULL
		 ORDER BY vc.created_at DESC
		 LIMIT 1
		   FOR UPDATE OF vc`,
		email,
	).Scan(&userID, &displayName, &status, &vcID, &codeHash, &attempts, &maxAttempts, &expiresAt)

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			s.auditBestEffort(ctx, audit.Event{
				ActorName:     "unknown",
				IP:            in.IP,
				UserAgent:     in.UserAgent,
				Action:        "auth.email.verify",
				Resource:      "auth",
				Outcome:       audit.OutcomeFailure,
				CorrelationID: in.CorrelationID,
				Details: map[string]any{
					"reason":     "no_open_code",
					"identifier": ident,
				},
			})
			return ErrInvalidVerifyCode
		}
		return fmt.Errorf("auth: loading verification code: %w", err)
	}

	if status != "pending" {
		s.auditBestEffort(ctx, audit.Event{
			ActorID:       userID,
			ActorName:     displayName,
			IP:            in.IP,
			UserAgent:     in.UserAgent,
			Action:        "auth.email.verify",
			Resource:      "user:" + userID,
			Outcome:       audit.OutcomeFailure,
			CorrelationID: in.CorrelationID,
			Details: map[string]any{
				"reason": "not_pending",
			},
		})
		return ErrInvalidVerifyCode
	}

	now := s.clock.Now().UTC()
	if !now.Before(expiresAt) || attempts >= maxAttempts {
		s.auditBestEffort(ctx, audit.Event{
			ActorID:       userID,
			ActorName:     displayName,
			IP:            in.IP,
			UserAgent:     in.UserAgent,
			Action:        "auth.email.verify",
			Resource:      "user:" + userID,
			Outcome:       audit.OutcomeFailure,
			CorrelationID: in.CorrelationID,
			Details: map[string]any{
				"reason": "expired_or_exhausted",
			},
		})
		return ErrInvalidVerifyCode
	}

	wantHash, err := s.keyed.SumString(crypto.PurposeVerifyCode, code)
	if err != nil {
		return fmt.Errorf("auth: hashing verification code: %w", err)
	}
	if !crypto.Equal(wantHash, codeHash) {
		if _, err := tx.Exec(ctx, `
			UPDATE verification_codes
			   SET attempts = attempts + 1
			 WHERE id = $1::uuid`,
			vcID,
		); err != nil {
			return fmt.Errorf("auth: incrementing verification attempts: %w", err)
		}
		if err := tx.Commit(ctx); err != nil {
			return fmt.Errorf("auth: committing verification attempt: %w", err)
		}
		s.auditBestEffort(ctx, audit.Event{
			ActorID:       userID,
			ActorName:     displayName,
			IP:            in.IP,
			UserAgent:     in.UserAgent,
			Action:        "auth.email.verify",
			Resource:      "user:" + userID,
			Outcome:       audit.OutcomeFailure,
			CorrelationID: in.CorrelationID,
			Details: map[string]any{
				"reason": "code_mismatch",
			},
		})
		return ErrInvalidVerifyCode
	}

	if _, err := tx.Exec(ctx, `
		UPDATE verification_codes
		   SET consumed_at = $1
		 WHERE id = $2::uuid`,
		now,
		vcID,
	); err != nil {
		return fmt.Errorf("auth: consuming verification code: %w", err)
	}

	if _, err := tx.Exec(ctx, `
		UPDATE users
		   SET status = 'active',
		       email_verified_at = $1,
		       updated_at = $1
		 WHERE id = $2::uuid
		   AND status = 'pending'
		   AND deleted_at IS NULL`,
		now,
		userID,
	); err != nil {
		return fmt.Errorf("auth: activating user: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("auth: committing verification: %w", err)
	}

	if s.aud != nil {
		if _, err := s.aud.Record(ctx, audit.Event{
			ActorID:       userID,
			ActorName:     displayName,
			IP:            in.IP,
			UserAgent:     in.UserAgent,
			Action:        "auth.email.verify",
			Resource:      "user:" + userID,
			Outcome:       audit.OutcomeSuccess,
			CorrelationID: in.CorrelationID,
		}); err != nil {
			return fmt.Errorf("auth: recording verify audit event: %w", err)
		}
	}

	return nil
}

// ResendVerification verifies CAPTCHA and issues a fresh 6-digit OTP for pending accounts,
// invalidating any prior open codes. Unknown or already-active emails return nil (no enumeration).
func (s *RegisterService) ResendVerification(ctx context.Context, in ResendVerificationInput) error {
	email, ok := normalizeRegisterEmail(in.Email)
	if !ok {
		return ErrInvalidInput
	}

	if s.captcha == nil || strings.TrimSpace(in.CaptchaToken) == "" {
		return ErrCaptchaFailed
	}
	if err := s.captcha.Verify(ctx, in.CaptchaToken, in.IP); err != nil {
		return ErrCaptchaFailed
	}

	ident, err := shortEmailIdent(s.keyed, email)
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
			s.auditBestEffort(ctx, audit.Event{
				ActorName:     "unknown",
				IP:            in.IP,
				UserAgent:     in.UserAgent,
				Action:        "auth.email.resend",
				Resource:      "auth",
				Outcome:       audit.OutcomeDenied,
				CorrelationID: in.CorrelationID,
				Details: map[string]any{
					"reason":     "unknown_user",
					"identifier": ident,
				},
			})
			return nil
		}
		return fmt.Errorf("auth: looking up user for resend: %w", err)
	}

	if status != "pending" {
		s.auditBestEffort(ctx, audit.Event{
			ActorID:       userID,
			ActorName:     displayName,
			IP:            in.IP,
			UserAgent:     in.UserAgent,
			Action:        "auth.email.resend",
			Resource:      "user:" + userID,
			Outcome:       audit.OutcomeDenied,
			CorrelationID: in.CorrelationID,
			Details: map[string]any{
				"reason": "not_pending",
			},
		})
		return nil
	}

	code, err := crypto.NumericCode(verifyCodeDigits)
	if err != nil {
		return fmt.Errorf("auth: generating verification code: %w", err)
	}
	codeHash, err := s.keyed.SumString(crypto.PurposeVerifyCode, code)
	if err != nil {
		return fmt.Errorf("auth: hashing verification code: %w", err)
	}

	tx, err := beginRegisterTx(ctx, s.db)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	now := s.clock.Now().UTC()
	expiresAt := now.Add(verifyCodeTTL)

	if _, err := tx.Exec(ctx, `
		UPDATE verification_codes
		   SET consumed_at = $1
		 WHERE user_id = $2::uuid
		   AND purpose = 'email_verify'
		   AND consumed_at IS NULL`,
		now,
		userID,
	); err != nil {
		return fmt.Errorf("auth: invalidating prior verification codes: %w", err)
	}

	if _, err := tx.Exec(ctx, `
		INSERT INTO verification_codes (user_id, purpose, code_hash, attempts, max_attempts, created_at, expires_at)
		VALUES ($1::uuid, 'email_verify', $2, 0, $3, $4, $5)`,
		userID,
		codeHash,
		verifyCodeMaxAttempts,
		now,
		expiresAt,
	); err != nil {
		return fmt.Errorf("auth: storing resent verification code: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("auth: committing verification resend: %w", err)
	}

	s.auditBestEffort(ctx, audit.Event{
		ActorID:       userID,
		ActorName:     displayName,
		IP:            in.IP,
		UserAgent:     in.UserAgent,
		Action:        "auth.email.resend",
		Resource:      "user:" + userID,
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: in.CorrelationID,
	})

	if s.mailer != nil {
		if err := s.mailer.SendVerificationCode(ctx, email, code); err != nil {
			s.log.WarnContext(ctx, "failed to send verification email", "user_id", userID)
			return fmt.Errorf("auth: sending verification code: %w", err)
		}
	}

	return nil
}

func (s *RegisterService) auditBestEffort(ctx context.Context, ev audit.Event) {
	if s.aud == nil {
		return
	}
	if _, err := s.aud.Record(ctx, ev); err != nil {
		s.log.ErrorContext(ctx, "failed to record audit event", "action", ev.Action, "error", err.Error())
	}
}

func beginRegisterTx(ctx context.Context, db DB) (pgx.Tx, error) {
	b, ok := db.(txBeginner)
	if !ok {
		return nil, errors.New("auth: database does not support transactions")
	}
	tx, err := b.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("auth: begin transaction: %w", err)
	}
	return tx, nil
}

func normalizeRegisterEmail(raw string) (string, bool) {
	email := strings.ToLower(strings.TrimSpace(raw))
	n := utf8.RuneCountInString(email)
	if n < minEmailLen || n > maxEmailLen {
		return "", false
	}
	if strings.IndexFunc(email, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) >= 0 {
		return "", false
	}
	at := strings.IndexByte(email, '@')
	if at <= 0 || at >= len(email)-1 || strings.Count(email, "@") != 1 {
		return "", false
	}
	return email, true
}

func normalizeBoundedText(raw string, maxRunes int) (string, bool) {
	s := strings.TrimSpace(raw)
	n := utf8.RuneCountInString(s)
	if n < 1 || n > maxRunes {
		return "", false
	}
	if strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return "", false
	}
	return s, true
}

func shortEmailIdent(keyed *crypto.Hasher, normalizedEmail string) (string, error) {
	sum, err := keyed.SumString(crypto.PurposeLoginThrottle, normalizedEmail)
	if err != nil {
		return "", fmt.Errorf("auth: computing identifier digest: %w", err)
	}
	return hex.EncodeToString(sum[:4]), nil
}

func registerIPString(ip netip.Addr) string {
	if !ip.IsValid() {
		return ""
	}
	return ip.Unmap().String()
}
