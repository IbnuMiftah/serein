package alerts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"serein/backend/internal/audit"
	"serein/backend/internal/rbac"
)

// DefaultEscalationDelay is the 15-minute SLA before an unacknowledged alert escalates to admins (SPEC.md 2.5.2).
const DefaultEscalationDelay = 15 * time.Minute

var (
	ErrNotFound  = errors.New("alerts: not found")
	ErrForbidden = errors.New("alerts: forbidden")
	ErrConflict  = errors.New("alerts: alert already closed or acknowledged")
)

// DB is the minimal pgx interface needed by Service.
type DB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Clock provides injectable time so escalation tests run deterministically without sleeping.
type Clock interface {
	Now() time.Time
}

// SystemClock returns real wall-clock time.
type SystemClock struct{}

func (SystemClock) Now() time.Time { return time.Now() }

// Notifier delivers alert notifications (email / in-app) to security officers and escalated admins.
type Notifier interface {
	NotifySecurityOfficers(ctx context.Context, a Alert) error
	NotifyAdminsEscalation(ctx context.Context, a Alert) error
}

// Actor identifies the operator reading or acknowledging alerts.
type Actor struct {
	UserID        string
	DisplayName   string
	IP            netip.Addr
	UserAgent     string
	CorrelationID string
	Roles         []rbac.Role
}

// Alert is a persisted security alert row.
type Alert struct {
	ID             string
	Rule           Rule
	Severity       Severity
	Title          string
	Details        map[string]any
	Status         Status
	CreatedAt      time.Time
	EscalatesAt    time.Time
	Escalated      bool
	EscalatedAt    *time.Time
	AcknowledgedBy string
	AcknowledgedAt *time.Time
}

// Service manages alert evaluation, persistence, role-scoped listing, acknowledgement, and escalation.
type Service struct {
	db              DB
	aud             *audit.Logger
	notifier        Notifier
	clock           Clock
	escalationDelay time.Duration
	log             *slog.Logger
}

// NewService constructs an alerts.Service with injected dependencies.
func NewService(
	db DB,
	aud *audit.Logger,
	notifier Notifier,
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
		db:              db,
		aud:             aud,
		notifier:        notifier,
		clock:           clock,
		escalationDelay: DefaultEscalationDelay,
		log:             log,
	}
}

// EvaluateAndRaise evaluates sig against the rule engine. If a rule fires, it persists the alert,
// emits a structured system_event log, notifies security officers, and returns (alert, true, nil).
func (s *Service) EvaluateAndRaise(ctx context.Context, sig Signal) (Alert, bool, error) {
	cand, triggered := EvaluateSignal(sig)
	if !triggered {
		return Alert{}, false, nil
	}

	detailsJSON, err := json.Marshal(cand.Details)
	if err != nil {
		return Alert{}, false, fmt.Errorf("alerts: marshaling details: %w", err)
	}

	now := s.clock.Now().UTC()
	escalatesAt := now.Add(s.escalationDelay)

	var a Alert
	err = s.db.QueryRow(ctx, `
		INSERT INTO alerts (rule, severity, title, details, status, created_at, escalates_at, escalated)
		VALUES ($1, $2, $3, $4::jsonb, 'open', $5::timestamptz, $6::timestamptz, false)
		RETURNING id::text, rule, severity, title, status, created_at, escalates_at, escalated`,
		string(cand.Rule),
		string(cand.Severity),
		cand.Title,
		string(detailsJSON),
		now,
		escalatesAt,
	).Scan(
		&a.ID,
		&a.Rule,
		&a.Severity,
		&a.Title,
		&a.Status,
		&a.CreatedAt,
		&a.EscalatesAt,
		&a.Escalated,
	)
	if err != nil {
		return Alert{}, false, fmt.Errorf("alerts: inserting alert: %w", err)
	}
	a.Details = cand.Details

	s.log.WarnContext(ctx, "system_event",
		"event", "security_alert",
		"alert_id", a.ID,
		"rule", string(a.Rule),
		"severity", string(a.Severity),
	)

	if s.notifier != nil {
		if err := s.notifier.NotifySecurityOfficers(ctx, a); err != nil {
			s.log.ErrorContext(ctx, "failed to notify security officers of alert", "alert_id", a.ID, "error", err.Error())
		}
	}

	s.auditBestEffort(ctx, audit.Event{
		ActorName: "system",
		Action:    "alert.raised",
		Resource:  "alert:" + a.ID,
		Outcome:   audit.OutcomeSuccess,
		Details: map[string]any{
			"rule":     string(a.Rule),
			"severity": string(a.Severity),
		},
	})

	return a, true, nil
}

// EscalateDue finds all open, unescalated alerts whose escalates_at <= now, atomically marks
// them escalated, notifies admins, and audits each escalation. Acknowledged alerts are untouched.
func (s *Service) EscalateDue(ctx context.Context) ([]Alert, error) {
	now := s.clock.Now().UTC()
	rows, err := s.db.Query(ctx, `
		UPDATE alerts
		   SET escalated = true,
		       escalated_at = $1::timestamptz
		 WHERE status = 'open'
		   AND escalated = false
		   AND escalates_at <= $1::timestamptz
		 RETURNING id::text, rule, severity, title, details, status, created_at, escalates_at, escalated, escalated_at`,
		now,
	)
	if err != nil {
		return nil, fmt.Errorf("alerts: escalating due alerts: %w", err)
	}
	defer rows.Close()

	var escalated []Alert
	for rows.Next() {
		var (
			a          Alert
			rawDetails []byte
		)
		if err := rows.Scan(
			&a.ID,
			&a.Rule,
			&a.Severity,
			&a.Title,
			&rawDetails,
			&a.Status,
			&a.CreatedAt,
			&a.EscalatesAt,
			&a.Escalated,
			&a.EscalatedAt,
		); err != nil {
			return nil, fmt.Errorf("alerts: scanning escalated alert: %w", err)
		}
		_ = json.Unmarshal(rawDetails, &a.Details)
		escalated = append(escalated, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("alerts: iterating escalated alerts: %w", err)
	}

	for _, a := range escalated {
		s.log.WarnContext(ctx, "system_event",
			"event", "security_alert_escalated",
			"alert_id", a.ID,
			"rule", string(a.Rule),
		)
		if s.notifier != nil {
			if err := s.notifier.NotifyAdminsEscalation(ctx, a); err != nil {
				s.log.ErrorContext(ctx, "failed to notify admins of alert escalation", "alert_id", a.ID, "error", err.Error())
			}
		}
		s.auditBestEffort(ctx, audit.Event{
			ActorName: "system",
			Action:    "alert.escalated",
			Resource:  "alert:" + a.ID,
			Outcome:   audit.OutcomeSuccess,
			Details: map[string]any{
				"rule":     string(a.Rule),
				"severity": string(a.Severity),
			},
		})
	}
	return escalated, nil
}

// Acknowledge marks an open alert acknowledged, stopping future escalation.
// Per SPEC.md Appendix B: security_officer may acknowledge any alert; admin may acknowledge
// ONLY escalated alerts; auditor and member are denied.
func (s *Service) Acknowledge(ctx context.Context, actor Actor, alertID string) (Alert, error) {
	isOfficer := slices.Contains(actor.Roles, rbac.RoleSecurityOfficer)
	isAdmin := slices.Contains(actor.Roles, rbac.RoleAdmin)
	if !isOfficer && !isAdmin {
		return Alert{}, ErrForbidden
	}

	var (
		a          Alert
		rawDetails []byte
		ackBy      *string
	)
	err := s.db.QueryRow(ctx, `
		SELECT id::text, rule, severity, title, details, status, created_at, escalates_at,
		       escalated, escalated_at, acknowledged_by::text, acknowledged_at
		  FROM alerts
		 WHERE id = $1::uuid`,
		alertID,
	).Scan(
		&a.ID,
		&a.Rule,
		&a.Severity,
		&a.Title,
		&rawDetails,
		&a.Status,
		&a.CreatedAt,
		&a.EscalatesAt,
		&a.Escalated,
		&a.EscalatedAt,
		&ackBy,
		&a.AcknowledgedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Alert{}, ErrNotFound
		}
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "22P02" {
			return Alert{}, ErrNotFound
		}
		return Alert{}, fmt.Errorf("alerts: loading alert: %w", err)
	}
	_ = json.Unmarshal(rawDetails, &a.Details)

	if !isOfficer && !a.Escalated {
		return Alert{}, ErrForbidden
	}
	if a.Status != StatusOpen {
		return Alert{}, ErrConflict
	}

	now := s.clock.Now().UTC()
	tag, err := s.db.Exec(ctx, `
		UPDATE alerts
		   SET status = 'acknowledged',
		       acknowledged_by = $2::uuid,
		       acknowledged_at = $3::timestamptz
		 WHERE id = $1::uuid
		   AND status = 'open'`,
		alertID,
		actor.UserID,
		now,
	)
	if err != nil {
		return Alert{}, fmt.Errorf("alerts: acknowledging alert: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return Alert{}, ErrConflict
	}

	a.Status = StatusAcknowledged
	a.AcknowledgedBy = actor.UserID
	a.AcknowledgedAt = &now

	s.auditBestEffort(ctx, audit.Event{
		ActorID:       actor.UserID,
		ActorName:     actorName(actor.DisplayName),
		IP:            actor.IP,
		UserAgent:     actor.UserAgent,
		Action:        "alert.ack",
		Resource:      "alert:" + a.ID,
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: actor.CorrelationID,
		Details: map[string]any{
			"rule":      string(a.Rule),
			"escalated": a.Escalated,
		},
	})
	return a, nil
}

// List returns alerts visible to actor: security_officer and auditor see all alerts;
// admin sees only escalated alerts (SPEC.md Appendix B); member is denied.
func (s *Service) List(ctx context.Context, actor Actor, statusFilter Status) ([]Alert, error) {
	canSeeAll := slices.Contains(actor.Roles, rbac.RoleSecurityOfficer) || slices.Contains(actor.Roles, rbac.RoleAuditor)
	isAdmin := slices.Contains(actor.Roles, rbac.RoleAdmin)
	if !canSeeAll && !isAdmin {
		return nil, ErrForbidden
	}

	onlyEscalated := !canSeeAll
	rows, err := s.db.Query(ctx, `
		SELECT id::text, rule, severity, title, details, status, created_at, escalates_at,
		       escalated, escalated_at, COALESCE(acknowledged_by::text, ''), acknowledged_at
		  FROM alerts
		 WHERE ($1::text = '' OR status = $1::text)
		   AND ($2::boolean = false OR escalated = true)
		 ORDER BY created_at DESC`,
		string(statusFilter),
		onlyEscalated,
	)
	if err != nil {
		return nil, fmt.Errorf("alerts: listing alerts: %w", err)
	}
	defer rows.Close()

	var out []Alert
	for rows.Next() {
		var (
			a          Alert
			rawDetails []byte
		)
		if err := rows.Scan(
			&a.ID,
			&a.Rule,
			&a.Severity,
			&a.Title,
			&rawDetails,
			&a.Status,
			&a.CreatedAt,
			&a.EscalatesAt,
			&a.Escalated,
			&a.EscalatedAt,
			&a.AcknowledgedBy,
			&a.AcknowledgedAt,
		); err != nil {
			return nil, fmt.Errorf("alerts: scanning alert: %w", err)
		}
		_ = json.Unmarshal(rawDetails, &a.Details)
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("alerts: iterating alerts: %w", err)
	}
	return out, nil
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
		s.log.ErrorContext(ctx, "failed to record alert audit event", "action", ev.Action, "error", err.Error())
	}
}
