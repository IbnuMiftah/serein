package rbac

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"serein/backend/internal/audit"
)

type spyConfigAlertRaiser struct {
	mu     sync.Mutex
	raised []string
}

func (s *spyConfigAlertRaiser) RaiseSecurityConfigChanged(_ context.Context, _, setting string, _, _ int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.raised = append(s.raised, setting)
	return nil
}

func TestSecuritySettingChangeApprovalSoDAndAlerts(t *testing.T) {
	env := newRoleReqTestEnv(t)
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	alertSpy := &spyConfigAlertRaiser{}
	svc := NewSettingsChangeService(env.db.App, env.authz, env.audApp, alertSpy, env.clock, log)

	admin := env.insertUser(t, "admin@example.com", "Admin User", []string{"member", "admin"})
	officer := env.insertUser(t, "officer@example.com", "Security Officer", []string{"member", "security_officer"})
	dual := env.insertUser(t, "dual@example.com", "Dual Role", []string{"member", "admin", "security_officer"})

	// Defaults seeded.
	cfg, err := svc.GetSettings(ctx)
	if err != nil || cfg.LockoutThreshold != 5 || cfg.AuditRetentionMonths != 12 {
		t.Fatalf("initial GetSettings = (%+v, %v)", cfg, err)
	}

	// Out-of-bounds value and non-admin requester rejected.
	if _, err := svc.RequestChange(ctx, admin, "lockout_threshold", 0, "Weakening lockout threshold to zero."); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("out-of-bounds value: err = %v, want ErrInvalidInput", err)
	}
	if _, err := svc.RequestChange(ctx, officer, "lockout_threshold", 6, "Officer trying to request a setting change."); !errors.Is(err, ErrForbidden) {
		t.Fatalf("officer requesting change: err = %v, want ErrForbidden", err)
	}

	// Admin requests valid change -> security_officer approves -> applied + alert raised + audited.
	ch, err := svc.RequestChange(ctx, admin, "lockout_threshold", 6, "Raise lockout threshold from 5 to 6 per quarterly review.")
	if err != nil || ch.Status != "pending" {
		t.Fatalf("RequestChange = (%+v, %v)", ch, err)
	}
	if _, err := svc.ApproveChange(ctx, admin, ch.ID, "admin tries"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("admin approving setting change: err = %v, want ErrForbidden", err)
	}
	applied, err := svc.ApproveChange(ctx, officer, ch.ID, "Approved for Q4.")
	if err != nil || applied.Status != "applied" {
		t.Fatalf("ApproveChange = (%+v, %v)", applied, err)
	}

	cfgAfter, err := svc.GetSettings(ctx)
	if err != nil || cfgAfter.LockoutThreshold != 6 {
		t.Fatalf("GetSettings after approve = (%+v, %v), want LockoutThreshold=6", cfgAfter, err)
	}
	if len(alertSpy.raised) != 1 || alertSpy.raised[0] != "lockout_threshold" {
		t.Fatalf("expected security_config_changed alert for lockout_threshold, got %v", alertSpy.raised)
	}

	// Dual-role user CANNOT self-approve (blocked in service AND by DB CHECK constraint).
	chSelf, err := svc.RequestChange(ctx, dual, "idle_timeout_minutes", 20, "Shortening idle session timeout to 20 minutes.")
	if err != nil {
		t.Fatalf("dual RequestChange: %v", err)
	}
	if _, err := svc.ApproveChange(ctx, dual, chSelf.ID, "self-approve"); !errors.Is(err, ErrSeparationOfDuties) {
		t.Fatalf("dual self-approve: err = %v, want ErrSeparationOfDuties", err)
	}
	_, err = env.db.App.Exec(ctx, `
		UPDATE security_setting_changes
		   SET status = 'applied', decided_by = $2::uuid, decided_at = now()
		 WHERE id = $1::uuid`,
		chSelf.ID, dual.UserID,
	)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
		t.Fatalf("direct SQL self-approval on security_setting_changes: err = %v, want SQLSTATE 23514", err)
	}

	// Reject closes the request permanently.
	if _, err := svc.RejectChange(ctx, officer, chSelf.ID, "Keep 30m idle timeout."); err != nil {
		t.Fatalf("RejectChange: %v", err)
	}
	if _, err := svc.ApproveChange(ctx, officer, chSelf.ID, "retry"); !errors.Is(err, ErrConflict) {
		t.Fatalf("approve after reject: err = %v, want ErrConflict", err)
	}

	// Audit log contains settings.change.approve.
	events, err := env.audAdm.List(ctx, audit.Filter{ActionPrefix: "settings.change"})
	if err != nil || len(events) < 3 {
		t.Fatalf("expected >= 3 settings.change audit events, got (%d, %v)", len(events), err)
	}
}
