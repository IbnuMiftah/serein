package mfa

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"serein/backend/internal/audit"
	"serein/backend/internal/crypto"
)

const (
	backupCodeCount = 10
	totpIssuer      = "Serein"
	totpAADPrefix   = "mfa.totp.secret:"
)

var (
	// ErrInvalidMFACode is returned for wrong, expired, replayed, or malformed TOTP/backup codes.
	ErrInvalidMFACode = errors.New("mfa: invalid code")
	// ErrNotEnrolled is returned when MFA is not enrolled or not yet enabled for the user.
	ErrNotEnrolled = errors.New("mfa: not enrolled")
	// ErrAlreadyEnabled is returned when attempting to enroll or re-enable already-active MFA.
	ErrAlreadyEnabled = errors.New("mfa: already enabled")
	// ErrMFAEnrollmentRequired is returned when a privileged user lacks MFA or tries to disable it.
	ErrMFAEnrollmentRequired = errors.New("mfa: enrollment required for privileged role")
)

// DB is the minimal pgx interface satisfied by *pgxpool.Pool and pgx.Tx.
type DB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

type txBeginner interface {
	Begin(ctx context.Context) (pgx.Tx, error)
}

// Clock makes time injectable for deterministic TOTP window and replay tests.
type Clock interface {
	Now() time.Time
}

// SystemClock returns real wall-clock time.
type SystemClock struct{}

func (SystemClock) Now() time.Time { return time.Now() }

// Actor carries the user identity and request metadata for audit logging.
type Actor struct {
	UserID        string
	DisplayName   string
	IP            netip.Addr
	UserAgent     string
	CorrelationID string
}

// Enrollment holds the one-time TOTP setup data shown to the user during enrolment.
type Enrollment struct {
	SecretBase32 string
	OTPAuthURI   string
}

// Service manages TOTP enrolment, replay-protected verification, backup codes, and privileged enforcement.
type Service struct {
	db    DB
	keys  *crypto.KeyRing
	keyed *crypto.Hasher
	aud   *audit.Logger
	clock Clock
	log   *slog.Logger
}

// NewService constructs an MFA Service with injected dependencies.
func NewService(
	db DB,
	keys *crypto.KeyRing,
	keyed *crypto.Hasher,
	aud *audit.Logger,
	clock Clock,
	log *slog.Logger,
) *Service {
	if clock == nil {
		clock = SystemClock{}
	}
	if log == nil {
		log = slog.Default()
	}
	return &Service{
		db:    db,
		keys:  keys,
		keyed: keyed,
		aud:   aud,
		clock: clock,
		log:   log,
	}
}

func totpAAD(userID string) []byte {
	return []byte(totpAADPrefix + userID)
}

// StartEnrollment generates a fresh TOTP secret, encrypts it at rest bound to userID,
// stores it in pending (enabled=false) state, and returns the secret/URI once.
func (s *Service) StartEnrollment(ctx context.Context, actor Actor, accountEmail string) (Enrollment, error) {
	var alreadyEnabled bool
	err := s.db.QueryRow(ctx, `SELECT enabled FROM mfa_totp WHERE user_id = $1`, actor.UserID).Scan(&alreadyEnabled)
	if err == nil && alreadyEnabled {
		return Enrollment{}, ErrAlreadyEnabled
	}
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return Enrollment{}, fmt.Errorf("mfa: checking existing enrollment: %w", err)
	}

	rawSecret, b32, err := GenerateSecret()
	if err != nil {
		return Enrollment{}, err
	}
	sealed, err := s.keys.Seal(rawSecret, totpAAD(actor.UserID))
	if err != nil {
		return Enrollment{}, fmt.Errorf("mfa: encrypting totp secret: %w", err)
	}

	now := s.clock.Now().UTC()
	if _, err := s.db.Exec(ctx, `
		INSERT INTO mfa_totp (user_id, secret_enc, enabled, enrolled_at, enabled_at, last_used_step)
		VALUES ($1, $2, false, $3::timestamptz, NULL, NULL)
		ON CONFLICT (user_id) DO UPDATE SET
			secret_enc = EXCLUDED.secret_enc,
			enabled = false,
			enrolled_at = EXCLUDED.enrolled_at,
			enabled_at = NULL,
			last_used_step = NULL
		WHERE mfa_totp.enabled = false`,
		actor.UserID,
		sealed,
		now,
	); err != nil {
		return Enrollment{}, fmt.Errorf("mfa: saving pending enrollment: %w", err)
	}

	s.auditBestEffort(ctx, audit.Event{
		ActorID:       actor.UserID,
		ActorName:     actorName(actor.DisplayName),
		IP:            actor.IP,
		UserAgent:     actor.UserAgent,
		Action:        "mfa.enroll.start",
		Resource:      "mfa",
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: actor.CorrelationID,
	})

	return Enrollment{
		SecretBase32: b32,
		OTPAuthURI:   BuildOTPAuthURI(totpIssuer, accountEmail, b32),
	}, nil
}

// Enable confirms a pending TOTP enrolment with a valid code, activates MFA, records
// last_used_step to block immediate replay, and generates 10 single-use backup codes.
func (s *Service) Enable(ctx context.Context, actor Actor, code string) ([]string, error) {
	tb, ok := s.db.(txBeginner)
	if !ok {
		return nil, errors.New("mfa: database does not support transactions")
	}
	tx, err := tb.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("mfa: starting enable tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var (
		secretEnc []byte
		enabled   bool
	)
	err = tx.QueryRow(ctx, `
		SELECT secret_enc, enabled
		  FROM mfa_totp
		 WHERE user_id = $1
		 FOR UPDATE`,
		actor.UserID,
	).Scan(&secretEnc, &enabled)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotEnrolled
		}
		return nil, fmt.Errorf("mfa: loading enrollment: %w", err)
	}
	if enabled {
		return nil, ErrAlreadyEnabled
	}

	secret, err := s.keys.Open(secretEnc, totpAAD(actor.UserID))
	if err != nil {
		return nil, fmt.Errorf("mfa: decrypting totp secret: %w", err)
	}

	now := s.clock.Now().UTC()
	step, valid := VerifyTOTPWindow(secret, code, now, totpDefaultSkew)
	if !valid {
		s.auditBestEffort(ctx, audit.Event{
			ActorID:       actor.UserID,
			ActorName:     actorName(actor.DisplayName),
			IP:            actor.IP,
			UserAgent:     actor.UserAgent,
			Action:        "mfa.enable",
			Resource:      "mfa",
			Outcome:       audit.OutcomeFailure,
			CorrelationID: actor.CorrelationID,
		})
		return nil, ErrInvalidMFACode
	}

	if _, err := tx.Exec(ctx, `
		UPDATE mfa_totp
		   SET enabled = true,
		       enabled_at = $2::timestamptz,
		       last_used_step = $3
		 WHERE user_id = $1`,
		actor.UserID,
		now,
		step,
	); err != nil {
		return nil, fmt.Errorf("mfa: activating totp: %w", err)
	}

	codes, err := s.replaceBackupCodesTx(ctx, tx, actor.UserID, now)
	if err != nil {
		return nil, err
	}

	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("mfa: committing enable tx: %w", err)
	}

	s.auditBestEffort(ctx, audit.Event{
		ActorID:       actor.UserID,
		ActorName:     actorName(actor.DisplayName),
		IP:            actor.IP,
		UserAgent:     actor.UserAgent,
		Action:        "mfa.enable",
		Resource:      "mfa",
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: actor.CorrelationID,
	})
	return codes, nil
}

// VerifyTOTP checks a 6-digit TOTP code with ±1 step tolerance and strict monotonic
// replay protection (a code for any step <= last_used_step is rejected).
func (s *Service) VerifyTOTP(ctx context.Context, actor Actor, code string) error {
	tb, ok := s.db.(txBeginner)
	if !ok {
		return errors.New("mfa: database does not support transactions")
	}
	tx, err := tb.Begin(ctx)
	if err != nil {
		return fmt.Errorf("mfa: starting verify tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var (
		secretEnc    []byte
		enabled      bool
		lastUsedStep *int64
	)
	err = tx.QueryRow(ctx, `
		SELECT secret_enc, enabled, last_used_step
		  FROM mfa_totp
		 WHERE user_id = $1
		 FOR UPDATE`,
		actor.UserID,
	).Scan(&secretEnc, &enabled, &lastUsedStep)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotEnrolled
		}
		return fmt.Errorf("mfa: loading totp record: %w", err)
	}
	if !enabled {
		return ErrNotEnrolled
	}

	secret, err := s.keys.Open(secretEnc, totpAAD(actor.UserID))
	if err != nil {
		return fmt.Errorf("mfa: decrypting totp secret: %w", err)
	}

	now := s.clock.Now().UTC()
	step, valid := VerifyTOTPWindow(secret, code, now, totpDefaultSkew)
	if !valid || (lastUsedStep != nil && step <= *lastUsedStep) {
		s.auditBestEffort(ctx, audit.Event{
			ActorID:       actor.UserID,
			ActorName:     actorName(actor.DisplayName),
			IP:            actor.IP,
			UserAgent:     actor.UserAgent,
			Action:        "auth.mfa.verify",
			Resource:      "mfa",
			Outcome:       audit.OutcomeFailure,
			CorrelationID: actor.CorrelationID,
			Details: map[string]any{
				"method": "totp",
			},
		})
		return ErrInvalidMFACode
	}

	if _, err := tx.Exec(ctx, `
		UPDATE mfa_totp
		   SET last_used_step = $2
		 WHERE user_id = $1`,
		actor.UserID,
		step,
	); err != nil {
		return fmt.Errorf("mfa: updating last_used_step: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("mfa: committing verify tx: %w", err)
	}

	s.auditBestEffort(ctx, audit.Event{
		ActorID:       actor.UserID,
		ActorName:     actorName(actor.DisplayName),
		IP:            actor.IP,
		UserAgent:     actor.UserAgent,
		Action:        "auth.mfa.verify",
		Resource:      "mfa",
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: actor.CorrelationID,
		Details: map[string]any{
			"method": "totp",
		},
	})
	return nil
}

// VerifyBackupCode atomically consumes a single-use backup code.
func (s *Service) VerifyBackupCode(ctx context.Context, actor Actor, code string) error {
	normalized := strings.ToUpper(strings.TrimSpace(code))
	if normalized == "" {
		return ErrInvalidMFACode
	}
	digest, err := s.keyed.SumString(crypto.PurposeBackupCode, normalized)
	if err != nil {
		return fmt.Errorf("mfa: hashing backup code: %w", err)
	}

	now := s.clock.Now().UTC()
	tag, err := s.db.Exec(ctx, `
		UPDATE mfa_backup_codes
		   SET used_at = $1::timestamptz
		 WHERE user_id = $2
		   AND code_hash = $3
		   AND used_at IS NULL`,
		now,
		actor.UserID,
		digest,
	)
	if err != nil {
		return fmt.Errorf("mfa: consuming backup code: %w", err)
	}
	if tag.RowsAffected() != 1 {
		s.auditBestEffort(ctx, audit.Event{
			ActorID:       actor.UserID,
			ActorName:     actorName(actor.DisplayName),
			IP:            actor.IP,
			UserAgent:     actor.UserAgent,
			Action:        "auth.mfa.verify",
			Resource:      "mfa",
			Outcome:       audit.OutcomeFailure,
			CorrelationID: actor.CorrelationID,
			Details: map[string]any{
				"method": "backup_code",
			},
		})
		return ErrInvalidMFACode
	}

	s.auditBestEffort(ctx, audit.Event{
		ActorID:       actor.UserID,
		ActorName:     actorName(actor.DisplayName),
		IP:            actor.IP,
		UserAgent:     actor.UserAgent,
		Action:        "auth.mfa.verify",
		Resource:      "mfa",
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: actor.CorrelationID,
		Details: map[string]any{
			"method": "backup_code",
		},
	})
	return nil
}

// RegenerateBackupCodes invalidates all prior backup codes and issues 10 fresh ones.
func (s *Service) RegenerateBackupCodes(ctx context.Context, actor Actor) ([]string, error) {
	tb, ok := s.db.(txBeginner)
	if !ok {
		return nil, errors.New("mfa: database does not support transactions")
	}
	tx, err := tb.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("mfa: starting regenerate tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var enabled bool
	err = tx.QueryRow(ctx, `SELECT enabled FROM mfa_totp WHERE user_id = $1 FOR UPDATE`, actor.UserID).Scan(&enabled)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, ErrNotEnrolled
		}
		return nil, fmt.Errorf("mfa: checking mfa status: %w", err)
	}
	if !enabled {
		return nil, ErrNotEnrolled
	}

	codes, err := s.replaceBackupCodesTx(ctx, tx, actor.UserID, s.clock.Now().UTC())
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("mfa: committing regenerate tx: %w", err)
	}

	s.auditBestEffort(ctx, audit.Event{
		ActorID:       actor.UserID,
		ActorName:     actorName(actor.DisplayName),
		IP:            actor.IP,
		UserAgent:     actor.UserAgent,
		Action:        "mfa.backup.regenerate",
		Resource:      "mfa",
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: actor.CorrelationID,
	})
	return codes, nil
}

// Disable removes TOTP and backup codes for non-privileged users.
// Users holding any privileged role (admin, security_officer, auditor) are blocked with ErrMFAEnrollmentRequired.
func (s *Service) Disable(ctx context.Context, actor Actor) error {
	priv, err := s.hasPrivilegedRole(ctx, s.db, actor.UserID)
	if err != nil {
		return err
	}
	if priv {
		s.auditBestEffort(ctx, audit.Event{
			ActorID:       actor.UserID,
			ActorName:     actorName(actor.DisplayName),
			IP:            actor.IP,
			UserAgent:     actor.UserAgent,
			Action:        "mfa.disable",
			Resource:      "mfa",
			Outcome:       audit.OutcomeDenied,
			CorrelationID: actor.CorrelationID,
			Details: map[string]any{
				"reason": "privileged_role_requires_mfa",
			},
		})
		return ErrMFAEnrollmentRequired
	}

	tb, ok := s.db.(txBeginner)
	if !ok {
		return errors.New("mfa: database does not support transactions")
	}
	tx, err := tb.Begin(ctx)
	if err != nil {
		return fmt.Errorf("mfa: starting disable tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `DELETE FROM mfa_backup_codes WHERE user_id = $1`, actor.UserID); err != nil {
		return fmt.Errorf("mfa: deleting backup codes: %w", err)
	}
	tag, err := tx.Exec(ctx, `DELETE FROM mfa_totp WHERE user_id = $1`, actor.UserID)
	if err != nil {
		return fmt.Errorf("mfa: deleting totp record: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotEnrolled
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("mfa: committing disable tx: %w", err)
	}

	s.auditBestEffort(ctx, audit.Event{
		ActorID:       actor.UserID,
		ActorName:     actorName(actor.DisplayName),
		IP:            actor.IP,
		UserAgent:     actor.UserAgent,
		Action:        "mfa.disable",
		Resource:      "mfa",
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: actor.CorrelationID,
	})
	return nil
}

// IsEnabled reports whether the user currently has enabled TOTP MFA.
func (s *Service) IsEnabled(ctx context.Context, userID string) (bool, error) {
	var enabled bool
	err := s.db.QueryRow(ctx, `SELECT enabled FROM mfa_totp WHERE user_id = $1`, userID).Scan(&enabled)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return false, nil
		}
		return false, fmt.Errorf("mfa: checking enabled state: %w", err)
	}
	return enabled, nil
}

// CheckPrivilegedMFAEnforcement enforces SPEC.md 1.5.1/1.5.2:
// users holding any privileged role (admin, security_officer, auditor) MUST have MFA enabled
// before a session token can be issued.
func (s *Service) CheckPrivilegedMFAEnforcement(ctx context.Context, userID string) error {
	priv, err := s.hasPrivilegedRole(ctx, s.db, userID)
	if err != nil {
		return err
	}
	if !priv {
		return nil
	}
	enabled, err := s.IsEnabled(ctx, userID)
	if err != nil {
		return err
	}
	if !enabled {
		return ErrMFAEnrollmentRequired
	}
	return nil
}

func (s *Service) hasPrivilegedRole(ctx context.Context, db DB, userID string) (bool, error) {
	var priv bool
	err := db.QueryRow(ctx, `
		SELECT EXISTS (
			SELECT 1
			  FROM role_assignments ra
			  JOIN roles r ON r.name = ra.role
			 WHERE ra.user_id = $1
			   AND ra.revoked_at IS NULL
			   AND r.privileged = true
		)`,
		userID,
	).Scan(&priv)
	if err != nil {
		return false, fmt.Errorf("mfa: checking privileged roles: %w", err)
	}
	return priv, nil
}

func (s *Service) replaceBackupCodesTx(ctx context.Context, tx pgx.Tx, userID string, now time.Time) ([]string, error) {
	if _, err := tx.Exec(ctx, `DELETE FROM mfa_backup_codes WHERE user_id = $1`, userID); err != nil {
		return nil, fmt.Errorf("mfa: clearing old backup codes: %w", err)
	}

	codes := make([]string, 0, backupCodeCount)
	for len(codes) < backupCodeCount {
		c, err := crypto.BackupCode()
		if err != nil {
			return nil, fmt.Errorf("mfa: generating backup code: %w", err)
		}
		digest, err := s.keyed.SumString(crypto.PurposeBackupCode, strings.ToUpper(c))
		if err != nil {
			return nil, fmt.Errorf("mfa: hashing backup code: %w", err)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO mfa_backup_codes (user_id, code_hash, created_at)
			VALUES ($1, $2, $3::timestamptz)`,
			userID,
			digest,
			now,
		); err != nil {
			return nil, fmt.Errorf("mfa: storing backup code: %w", err)
		}
		codes = append(codes, c)
	}
	return codes, nil
}

func (s *Service) auditBestEffort(ctx context.Context, ev audit.Event) {
	if s.aud == nil {
		return
	}
	if _, err := s.aud.Record(ctx, ev); err != nil {
		s.log.ErrorContext(ctx, "failed to record mfa audit event", "action", ev.Action, "error", err.Error())
	}
}

func actorName(name string) string {
	if name == "" {
		return "unknown"
	}
	return name
}
