package rbac

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"serein/backend/internal/audit"
)

// SecuritySettings mirrors the SecuritySettings schema in backend/openapi.yaml.
type SecuritySettings struct {
	LockoutThreshold       int `json:"lockout_threshold"`
	LockoutMinutes         int `json:"lockout_minutes"`
	AccessTokenMinutes     int `json:"access_token_minutes"`
	IdleTimeoutMinutes     int `json:"idle_timeout_minutes"`
	AbsoluteSessionHours   int `json:"absolute_session_hours"`
	AuditRetentionMonths   int `json:"audit_retention_months"`
	SystemLogRetentionDays int `json:"system_log_retention_days"`
}

// SettingChange is a dual-control security-setting change request.
type SettingChange struct {
	ID              string
	Setting         string
	OldValue        int
	NewValue        int
	Reason          string
	RequesterID     string
	Status          string
	CreatedAt       time.Time
	DecidedBy       string
	DecidedAt       *time.Time
	DecisionComment string
	AppliedAt       *time.Time
}

// ConfigAlertRaiser notifies the alerts engine whenever a security setting change is applied (SPEC.md 8.5 / 2.5.1).
type ConfigAlertRaiser interface {
	RaiseSecurityConfigChanged(ctx context.Context, actorID, setting string, oldVal, newVal int) error
}

type settingBounds struct {
	min int
	max int
}

// Hard safety bounds prevent even an approved change from disabling lockout,
// creating excessively long tokens, or shortening audit retention below 12 months.
var allowedSettingBounds = map[string]settingBounds{
	"lockout_threshold":         {min: 3, max: 10},
	"lockout_minutes":           {min: 5, max: 120},
	"access_token_minutes":      {min: 5, max: 30},
	"idle_timeout_minutes":      {min: 10, max: 120},
	"absolute_session_hours":    {min: 1, max: 48},
	"audit_retention_months":    {min: 12, max: 84},
	"system_log_retention_days": {min: 30, max: 365},
}

// SettingsChangeService manages dual-control security-configuration changes:
// admin requests (settings:request), security_officer approves/rejects (settings:approve),
// and the approver can never be the requester.
type SettingsChangeService struct {
	db     DB
	authz  *Authorizer
	aud    *audit.Logger
	alerts ConfigAlertRaiser
	clock  Clock
	log    *slog.Logger
}

// NewSettingsChangeService constructs a SettingsChangeService with injected dependencies.
func NewSettingsChangeService(
	db DB,
	authz *Authorizer,
	aud *audit.Logger,
	alerts ConfigAlertRaiser,
	clock Clock,
	log *slog.Logger,
) *SettingsChangeService {
	if clock == nil {
		clock = SystemClock{}
	}
	if log == nil {
		log = slog.Default()
	}
	return &SettingsChangeService{
		db:     db,
		authz:  authz,
		aud:    aud,
		alerts: alerts,
		clock:  clock,
		log:    log,
	}
}

// GetSettings returns the current active security settings.
func (s *SettingsChangeService) GetSettings(ctx context.Context) (SecuritySettings, error) {
	rows, err := s.db.Query(ctx, `SELECT key, value FROM security_settings`)
	if err != nil {
		return SecuritySettings{}, fmt.Errorf("rbac: loading security settings: %w", err)
	}
	defer rows.Close()

	var cfg SecuritySettings
	for rows.Next() {
		var k string
		var v int
		if err := rows.Scan(&k, &v); err != nil {
			return SecuritySettings{}, fmt.Errorf("rbac: scanning security setting: %w", err)
		}
		switch k {
		case "lockout_threshold":
			cfg.LockoutThreshold = v
		case "lockout_minutes":
			cfg.LockoutMinutes = v
		case "access_token_minutes":
			cfg.AccessTokenMinutes = v
		case "idle_timeout_minutes":
			cfg.IdleTimeoutMinutes = v
		case "absolute_session_hours":
			cfg.AbsoluteSessionHours = v
		case "audit_retention_months":
			cfg.AuditRetentionMonths = v
		case "system_log_retention_days":
			cfg.SystemLogRetentionDays = v
		}
	}
	if err := rows.Err(); err != nil {
		return SecuritySettings{}, fmt.Errorf("rbac: iterating security settings: %w", err)
	}
	return cfg, nil
}

// RequestChange creates a pending change request for setting. Requires PermSettingsRequest (admin).
func (s *SettingsChangeService) RequestChange(ctx context.Context, requester Subject, setting string, newValue int, reason string) (SettingChange, error) {
	if requester.UserID == "" {
		return SettingChange{}, ErrUnauthenticated
	}
	if _, err := s.authz.Authorize(ctx, requester, "POST /v1/admin/security-settings/changes", PermSettingsRequest); err != nil {
		return SettingChange{}, err
	}

	bounds, ok := allowedSettingBounds[setting]
	if !ok || newValue < bounds.min || newValue > bounds.max {
		return SettingChange{}, ErrInvalidInput
	}
	reason = strings.TrimSpace(reason)
	rn := utf8.RuneCountInString(reason)
	if rn < minRequestReasonLen || rn > maxRequestReasonLen {
		return SettingChange{}, ErrInvalidInput
	}

	var oldValue int
	if err := s.db.QueryRow(ctx, `SELECT value FROM security_settings WHERE key = $1`, setting).Scan(&oldValue); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return SettingChange{}, ErrInvalidInput
		}
		return SettingChange{}, fmt.Errorf("rbac: loading current setting %s: %w", setting, err)
	}
	if newValue == oldValue {
		return SettingChange{}, ErrInvalidInput
	}

	now := s.clock.Now().UTC()
	var ch SettingChange
	if err := s.db.QueryRow(ctx, `
		INSERT INTO security_setting_changes (setting, old_value, new_value, reason, requester_id, status, created_at)
		VALUES ($1, $2, $3, $4, $5::uuid, 'pending', $6::timestamptz)
		RETURNING id::text, setting, old_value, new_value, reason, requester_id::text, status, created_at`,
		setting,
		oldValue,
		newValue,
		reason,
		requester.UserID,
		now,
	).Scan(&ch.ID, &ch.Setting, &ch.OldValue, &ch.NewValue, &ch.Reason, &ch.RequesterID, &ch.Status, &ch.CreatedAt); err != nil {
		return SettingChange{}, fmt.Errorf("rbac: creating setting change request: %w", err)
	}

	s.auditBestEffort(ctx, audit.Event{
		ActorID:       requester.UserID,
		ActorName:     actorNameOrUnknown(requester.DisplayName),
		IP:            requester.IP,
		UserAgent:     requester.UserAgent,
		Action:        "settings.change.request",
		Resource:      "setting:" + setting,
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: requester.CorrelationID,
		Details: map[string]any{
			"change_id": ch.ID,
			"old_value": oldValue,
			"new_value": newValue,
		},
	})
	return ch, nil
}

// ApproveChange enforces PermSettingsApprove (security_officer) and Separation of Duties
// (decider != requester), applies the setting atomically, emits a system_event, raises an alert, and audits.
func (s *SettingsChangeService) ApproveChange(ctx context.Context, decider Subject, changeID, comment string) (SettingChange, error) {
	if decider.UserID == "" {
		return SettingChange{}, ErrUnauthenticated
	}
	if _, err := s.authz.Authorize(ctx, decider, "POST /v1/admin/security-settings/changes/{id}/approve", PermSettingsApprove); err != nil {
		return SettingChange{}, err
	}
	comment = strings.TrimSpace(comment)
	if utf8.RuneCountInString(comment) > maxCommentLen {
		return SettingChange{}, ErrInvalidInput
	}

	tb, ok := s.db.(txBeginner)
	if !ok {
		return SettingChange{}, errors.New("rbac: database does not support transactions")
	}
	tx, err := tb.Begin(ctx)
	if err != nil {
		return SettingChange{}, fmt.Errorf("rbac: starting setting approve tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	ch, err := lockSettingChange(ctx, tx, changeID)
	if err != nil {
		return SettingChange{}, err
	}
	if ch.Status != "pending" {
		return SettingChange{}, ErrConflict
	}
	if decider.UserID == ch.RequesterID {
		s.auditBestEffort(ctx, audit.Event{
			ActorID:       decider.UserID,
			ActorName:     actorNameOrUnknown(decider.DisplayName),
			IP:            decider.IP,
			UserAgent:     decider.UserAgent,
			Action:        "settings.change.sod_violation",
			Resource:      "setting:" + ch.Setting,
			Outcome:       audit.OutcomeDenied,
			CorrelationID: decider.CorrelationID,
			Details: map[string]any{
				"change_id": ch.ID,
				"reason":    "self_approval_blocked",
			},
		})
		return SettingChange{}, ErrSeparationOfDuties
	}

	now := s.clock.Now().UTC()
	var commentArg any
	if comment != "" {
		commentArg = comment
	}

	if _, err := tx.Exec(ctx, `
		UPDATE security_setting_changes
		   SET status = 'applied',
		       decided_by = $2::uuid,
		       decided_at = $3::timestamptz,
		       decision_comment = $4,
		       applied_at = $3::timestamptz
		 WHERE id = $1::uuid`,
		ch.ID,
		decider.UserID,
		now,
		commentArg,
	); err != nil {
		return SettingChange{}, mapDBError(err, "approving setting change")
	}

	if _, err := tx.Exec(ctx, `
		UPDATE security_settings
		   SET value = $2,
		       updated_at = $3::timestamptz
		 WHERE key = $1`,
		ch.Setting,
		ch.NewValue,
		now,
	); err != nil {
		return SettingChange{}, fmt.Errorf("rbac: applying security setting %s: %w", ch.Setting, err)
	}

	if err := tx.Commit(ctx); err != nil {
		return SettingChange{}, fmt.Errorf("rbac: committing setting change: %w", err)
	}

	s.log.WarnContext(ctx, "system_event",
		"event", "security_config_changed",
		"setting", ch.Setting,
		"old_value", ch.OldValue,
		"new_value", ch.NewValue,
		"approved_by", decider.UserID,
	)

	if s.alerts != nil {
		if err := s.alerts.RaiseSecurityConfigChanged(ctx, decider.UserID, ch.Setting, ch.OldValue, ch.NewValue); err != nil {
			s.log.ErrorContext(ctx, "failed to raise security_config_changed alert", "setting", ch.Setting, "error", err.Error())
		}
	}

	s.auditBestEffort(ctx, audit.Event{
		ActorID:       decider.UserID,
		ActorName:     actorNameOrUnknown(decider.DisplayName),
		IP:            decider.IP,
		UserAgent:     decider.UserAgent,
		Action:        "settings.change.approve",
		Resource:      "setting:" + ch.Setting,
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: decider.CorrelationID,
		Details: map[string]any{
			"change_id": ch.ID,
			"old_value": ch.OldValue,
			"new_value": ch.NewValue,
		},
	})

	ch.Status = "applied"
	ch.DecidedBy = decider.UserID
	ch.DecidedAt = &now
	ch.DecisionComment = comment
	ch.AppliedAt = &now
	return ch, nil
}

// RejectChange enforces PermSettingsApprove and SoD, closing the request as rejected.
func (s *SettingsChangeService) RejectChange(ctx context.Context, decider Subject, changeID, comment string) (SettingChange, error) {
	if decider.UserID == "" {
		return SettingChange{}, ErrUnauthenticated
	}
	if _, err := s.authz.Authorize(ctx, decider, "POST /v1/admin/security-settings/changes/{id}/reject", PermSettingsApprove); err != nil {
		return SettingChange{}, err
	}
	comment = strings.TrimSpace(comment)
	if utf8.RuneCountInString(comment) > maxCommentLen {
		return SettingChange{}, ErrInvalidInput
	}

	tb, ok := s.db.(txBeginner)
	if !ok {
		return SettingChange{}, errors.New("rbac: database does not support transactions")
	}
	tx, err := tb.Begin(ctx)
	if err != nil {
		return SettingChange{}, fmt.Errorf("rbac: starting setting reject tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	ch, err := lockSettingChange(ctx, tx, changeID)
	if err != nil {
		return SettingChange{}, err
	}
	if ch.Status != "pending" {
		return SettingChange{}, ErrConflict
	}
	if decider.UserID == ch.RequesterID {
		return SettingChange{}, ErrSeparationOfDuties
	}

	now := s.clock.Now().UTC()
	var commentArg any
	if comment != "" {
		commentArg = comment
	}

	if _, err := tx.Exec(ctx, `
		UPDATE security_setting_changes
		   SET status = 'rejected',
		       decided_by = $2::uuid,
		       decided_at = $3::timestamptz,
		       decision_comment = $4
		 WHERE id = $1::uuid`,
		ch.ID,
		decider.UserID,
		now,
		commentArg,
	); err != nil {
		return SettingChange{}, mapDBError(err, "rejecting setting change")
	}

	if err := tx.Commit(ctx); err != nil {
		return SettingChange{}, fmt.Errorf("rbac: committing setting rejection: %w", err)
	}

	s.auditBestEffort(ctx, audit.Event{
		ActorID:       decider.UserID,
		ActorName:     actorNameOrUnknown(decider.DisplayName),
		IP:            decider.IP,
		UserAgent:     decider.UserAgent,
		Action:        "settings.change.reject",
		Resource:      "setting:" + ch.Setting,
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: decider.CorrelationID,
		Details: map[string]any{
			"change_id": ch.ID,
		},
	})

	ch.Status = "rejected"
	ch.DecidedBy = decider.UserID
	ch.DecidedAt = &now
	ch.DecisionComment = comment
	return ch, nil
}

func lockSettingChange(ctx context.Context, db DB, id string) (SettingChange, error) {
	var (
		ch        SettingChange
		decidedBy *string
		comment   *string
	)
	err := db.QueryRow(ctx, `
		SELECT id::text, setting, old_value, new_value, reason, requester_id::text, status,
		       created_at, decided_by::text, decided_at, decision_comment, applied_at
		  FROM security_setting_changes
		 WHERE id = $1::uuid
		 FOR UPDATE`,
		id,
	).Scan(
		&ch.ID,
		&ch.Setting,
		&ch.OldValue,
		&ch.NewValue,
		&ch.Reason,
		&ch.RequesterID,
		&ch.Status,
		&ch.CreatedAt,
		&decidedBy,
		&ch.DecidedAt,
		&comment,
		&ch.AppliedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return SettingChange{}, ErrNotFound
		}
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "22P02" {
			return SettingChange{}, ErrNotFound
		}
		return SettingChange{}, fmt.Errorf("rbac: loading setting change: %w", err)
	}
	if decidedBy != nil {
		ch.DecidedBy = *decidedBy
	}
	if comment != nil {
		ch.DecisionComment = *comment
	}
	return ch, nil
}

func (s *SettingsChangeService) auditBestEffort(ctx context.Context, ev audit.Event) {
	if s.aud == nil {
		return
	}
	if _, err := s.aud.Record(ctx, ev); err != nil {
		s.log.ErrorContext(ctx, "failed to record setting change audit event", "action", ev.Action, "error", err.Error())
	}
}
