// Command api is the Serein API server.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"serein/backend/internal/alerts"
	"serein/backend/internal/audit"
	"serein/backend/internal/auth"
	"serein/backend/internal/config"
	"serein/backend/internal/httpx"
	"serein/backend/internal/mfa"
	"serein/backend/internal/rbac"
	"serein/backend/internal/tasks"
	"serein/backend/internal/users"
)

// App holds the wired runtime dependencies shared by HTTP handlers.
type App struct {
	Config       *config.Config
	Pool         *pgxpool.Pool
	Audit        *audit.Logger
	Authz        *rbac.Authorizer
	Register     *auth.RegisterService
	Login        *auth.LoginService
	Sessions     *auth.SessionService
	RoleRequests *rbac.RoleRequestService
	Tasks        *tasks.Service
	MFA          *mfa.Service
	Users        *users.Service
	Alerts       *alerts.Service
	pwHasher     *auth.PasswordHasher
	Log          *slog.Logger
	router       *rbac.Router
}

func newApp(
	cfg *config.Config,
	pool *pgxpool.Pool,
	captcha auth.CaptchaVerifier,
	mailer auth.Mailer,
	log *slog.Logger,
) *App {
	if log == nil {
		log = slog.Default()
	}
	var (
		audDB    audit.DB
		authDB   auth.DB
		rbacDB   rbac.DB
		tasksDB  tasks.DB
		mfaDB    mfa.DB
		alertsDB alerts.DB
	)
	if pool != nil {
		audDB = pool
		authDB = pool
		rbacDB = pool
		tasksDB = pool
		mfaDB = pool
		alertsDB = pool
	}
	aud := audit.New(audDB, cfg.Keys, log)
	pwHasher := auth.NewPasswordHasher(auth.DefaultArgon2, 4)
	breach := &auth.FallbackChecker{
		Primary:  &auth.HIBPChecker{},
		Fallback: auth.NewOfflineChecker(),
		Log:      log,
	}
	policy := &auth.PasswordPolicy{
		MinLen: 12,
		MaxLen: 128,
		Breach: breach,
	}
	reg := auth.NewRegisterService(authDB, pwHasher, policy, cfg.Hasher, captcha, mailer, aud, auth.SystemClock{}, log)
	loginSvc := auth.NewLoginService(authDB, pwHasher, cfg.Hasher, aud, auth.SystemClock{}, auth.DefaultThrottlePolicy(), log)
	sessionSvc := auth.NewSessionService(authDB, cfg.JWT, cfg.Hasher, aud, auth.SystemClock{}, auth.DefaultSessionConfig(), log)
	authz := rbac.NewAuthorizer(rbacDB, aud, nil, log)
	roleReqSvc := rbac.NewRoleRequestService(rbacDB, authz, aud, sessionRevokerAdapter{sessions: sessionSvc}, rbac.SystemClock{}, log)
	uploadDir := strings.TrimSpace(os.Getenv("SEREIN_UPLOAD_DIR"))
	if uploadDir == "" {
		uploadDir = filepath.Join(os.TempDir(), "serein-uploads")
	}
	taskSvc := tasks.NewService(tasksDB, aud, tasks.SystemClock{}, uploadDir, log)
	mfaSvc := mfa.NewService(mfaDB, cfg.Keys, cfg.Hasher, aud, mfa.SystemClock{}, log)

	var acctMailer users.AccountMailer
	if smtpHost := strings.TrimSpace(os.Getenv("SMTP_HOST")); smtpHost != "" {
		if smtpPort, err := strconv.Atoi(strings.TrimSpace(os.Getenv("SMTP_PORT"))); err == nil && smtpPort >= 1 && smtpPort <= 65535 {
			acctMailer = newSMTPAccountMailer(smtpHost, smtpPort, os.Getenv("SMTP_FROM"), log)
		}
	}
	usersSvc := users.NewService(authDB, pwHasher, policy, cfg.Hasher, sessionSvc, mfaSvc, captcha, acctMailer, aud, auth.SystemClock{}, log)
	alertsSvc := alerts.NewService(alertsDB, aud, nil, alerts.SystemClock{}, log)

	return &App{
		Config:       cfg,
		Pool:         pool,
		Audit:        aud,
		Authz:        authz,
		Register:     reg,
		Login:        loginSvc,
		Sessions:     sessionSvc,
		RoleRequests: roleReqSvc,
		Tasks:        taskSvc,
		MFA:          mfaSvc,
		Users:        usersSvc,
		Alerts:       alertsSvc,
		pwHasher:     pwHasher,
		Log:          log,
	}
}

func isTaskAttachmentUploadPath(path string) bool {
	parts := strings.Split(path, "/")
	return len(parts) == 5 && parts[0] == "" && parts[1] == "v1" && parts[2] == "tasks" && parts[3] != "" && parts[4] == "attachments"
}

func (a *App) routes() http.Handler {
	authz := a.Authz
	if authz == nil {
		var authzDB rbac.DB
		if a.Pool != nil {
			authzDB = a.Pool
		}
		authz = rbac.NewAuthorizer(authzDB, a.Audit, nil, a.Log)
		a.Authz = authz
	}
	rt := rbac.NewRouter(a.bearerAuthenticate, authz)
	a.router = rt

	rt.MustHandleFunc("GET /healthz", []rbac.Permission{rbac.PermPublic}, a.handleHealthz)
	rt.MustHandleFunc("POST /v1/auth/register", []rbac.Permission{rbac.PermPublic}, a.handleRegister)
	rt.MustHandleFunc("POST /v1/auth/verify-email", []rbac.Permission{rbac.PermPublic}, a.handleVerifyEmail)
	rt.MustHandleFunc("POST /v1/auth/resend-verification", []rbac.Permission{rbac.PermPublic}, a.handleResendVerification)
	rt.MustHandleFunc("POST /v1/auth/login", []rbac.Permission{rbac.PermPublic}, a.handleLogin)
	rt.MustHandleFunc("POST /v1/auth/refresh", []rbac.Permission{rbac.PermPublic}, a.handleRefresh)
	rt.MustHandleFunc("POST /v1/auth/logout", []rbac.Permission{rbac.PermAccountSelf}, a.handleLogout)

	rt.MustHandleFunc("POST /v1/role-requests", []rbac.Permission{rbac.PermRolesRequest}, a.handleCreateRoleRequest)
	rt.MustHandleFunc("GET /v1/role-requests/mine", []rbac.Permission{rbac.PermRolesRequest}, a.handleListMyRoleRequests)
	rt.MustHandleFunc("GET /v1/role-requests/pending", []rbac.Permission{rbac.PermRolesApprove}, a.handleListPendingRoleRequests)
	rt.MustHandleFunc("GET /v1/role-requests/{id}", []rbac.Permission{rbac.PermRolesRequest}, a.handleGetRoleRequest)
	rt.MustHandleFunc("POST /v1/role-requests/{id}/approve", []rbac.Permission{rbac.PermRolesApprove}, a.handleApproveRoleRequest)
	rt.MustHandleFunc("POST /v1/role-requests/{id}/reject", []rbac.Permission{rbac.PermRolesApprove}, a.handleRejectRoleRequest)
	rt.MustHandleFunc("POST /v1/role-requests/{id}/cancel", []rbac.Permission{rbac.PermRolesRequest}, a.handleCancelRoleRequest)

	rt.MustHandleFunc("GET /v1/tasks", []rbac.Permission{rbac.PermTasksOwn}, a.handleListTasks)
	rt.MustHandleFunc("POST /v1/tasks", []rbac.Permission{rbac.PermTasksOwn}, a.handleCreateTask)
	rt.MustHandleFunc("GET /v1/tasks/{id}", []rbac.Permission{rbac.PermTasksOwn}, a.handleGetTask)
	rt.MustHandleFunc("PATCH /v1/tasks/{id}", []rbac.Permission{rbac.PermTasksOwn}, a.handleUpdateTask)
	rt.MustHandleFunc("DELETE /v1/tasks/{id}", []rbac.Permission{rbac.PermTasksOwn}, a.handleDeleteTask)
	rt.MustHandleFunc("GET /v1/tasks/{id}/attachments", []rbac.Permission{rbac.PermTasksOwn}, a.handleListAttachments)
	rt.MustHandleFunc("POST /v1/tasks/{id}/attachments", []rbac.Permission{rbac.PermTasksOwn}, a.handleUploadAttachment)
	rt.MustHandleFunc("GET /v1/tasks/{id}/attachments/{attachment_id}", []rbac.Permission{rbac.PermTasksOwn}, a.handleDownloadAttachment)
	rt.MustHandleFunc("DELETE /v1/tasks/{id}/attachments/{attachment_id}", []rbac.Permission{rbac.PermTasksOwn}, a.handleDeleteAttachment)

	rt.MustHandleFunc("POST /v1/auth/password/forgot", []rbac.Permission{rbac.PermPublic}, a.handleForgotPassword)
	rt.MustHandleFunc("POST /v1/auth/password/reset", []rbac.Permission{rbac.PermPublic}, a.handleResetPassword)
	rt.MustHandleFunc("GET /v1/me", []rbac.Permission{rbac.PermAccountSelf}, a.handleGetMe)
	rt.MustHandleFunc("PATCH /v1/me", []rbac.Permission{rbac.PermAccountSelf}, a.handlePatchMe)
	rt.MustHandleFunc("POST /v1/me/password", []rbac.Permission{rbac.PermAccountSelf}, a.handleChangePassword)
	rt.MustHandleFunc("POST /v1/me/email-change", []rbac.Permission{rbac.PermAccountSelf}, a.handleStartEmailChange)
	rt.MustHandleFunc("POST /v1/me/email-change/confirm", []rbac.Permission{rbac.PermAccountSelf}, a.handleConfirmEmailChange)
	rt.MustHandleFunc("GET /v1/me/sessions", []rbac.Permission{rbac.PermAccountSelf}, a.handleListMySessions)
	rt.MustHandleFunc("DELETE /v1/me/sessions/{id}", []rbac.Permission{rbac.PermAccountSelf}, a.handleDeleteMySession)
	rt.MustHandleFunc("POST /v1/me/sessions/revoke-others", []rbac.Permission{rbac.PermAccountSelf}, a.handleRevokeOtherSessions)

	rt.MustHandleFunc("POST /v1/me/mfa/enroll", []rbac.Permission{rbac.PermAccountSelf}, a.handleMFAEnroll)
	rt.MustHandleFunc("POST /v1/me/mfa/enable", []rbac.Permission{rbac.PermAccountSelf}, a.handleMFAEnable)
	rt.MustHandleFunc("POST /v1/me/mfa/backup-codes/regenerate", []rbac.Permission{rbac.PermAccountSelf}, a.handleMFARegenerateBackupCodes)
	rt.MustHandleFunc("DELETE /v1/me/mfa", []rbac.Permission{rbac.PermAccountSelf}, a.handleMFADisable)

	rt.MustHandleFunc("GET /v1/admin/users", []rbac.Permission{rbac.PermUsersRead}, a.handleAdminListUsers)
	rt.MustHandleFunc("GET /v1/admin/users/{id}", []rbac.Permission{rbac.PermUsersRead}, a.handleAdminGetUser)
	rt.MustHandleFunc("POST /v1/admin/users/{id}/disable", []rbac.Permission{rbac.PermUsersContain}, a.handleAdminDisableUser)
	rt.MustHandleFunc("POST /v1/admin/users/{id}/enable", []rbac.Permission{rbac.PermUsersContain}, a.handleAdminEnableUser)
	rt.MustHandleFunc("POST /v1/admin/users/{id}/unlock", []rbac.Permission{rbac.PermUsersContain}, a.handleAdminUnlockUser)
	rt.MustHandleFunc("POST /v1/admin/users/{id}/force-logout", []rbac.Permission{rbac.PermUsersContain}, a.handleAdminForceLogout)

	rt.MustHandleFunc("GET /v1/audit/events", []rbac.Permission{rbac.PermAuditRead}, a.handleAuditEvents)
	rt.MustHandleFunc("GET /v1/audit/verify", []rbac.Permission{rbac.PermAuditVerify}, a.handleAuditVerify)
	rt.MustHandleFunc("GET /v1/audit/export", []rbac.Permission{rbac.PermAuditExport}, a.handleAuditExport)

	const maxUploadBodyBytes = tasks.MaxAttachmentBytes + (64 << 10)
	limitByRoute := func(next http.Handler) http.Handler {
		jsonLimit := httpx.LimitBody(httpx.DefaultMaxBodyBytes)(next)
		uploadLimit := httpx.LimitBody(maxUploadBodyBytes)(next)
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && isTaskAttachmentUploadPath(r.URL.Path) {
				uploadLimit.ServeHTTP(w, r)
				return
			}
			jsonLimit.ServeHTTP(w, r)
		})
	}

	return httpx.Chain(
		rt,
		httpx.WithRecover(a.Log),
		httpx.WithCorrelationID,
		httpx.WithSecurityHeaders,
		httpx.WithAccessLog(a.Log),
		limitByRoute,
	)
}

func openDB(ctx context.Context, databaseURL config.Secret) (*pgxpool.Pool, error) {
	poolCfg, err := pgxpool.ParseConfig(databaseURL.Reveal())
	if err != nil {
		return nil, errors.New("database configuration parse failed")
	}
	pool, err := pgxpool.NewWithConfig(ctx, poolCfg)
	if err != nil {
		return nil, errors.New("database pool initialization failed")
	}
	pingCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("database ping failed: %w", err)
	}
	return pool, nil
}

func loadMailAndCaptchaFromEnv(env config.Env, log *slog.Logger) (*auth.SMTPMailer, *auth.HCaptchaVerifier, error) {
	smtpHost := strings.TrimSpace(os.Getenv("SMTP_HOST"))
	if smtpHost == "" {
		return nil, nil, errors.New("SMTP_HOST: required")
	}
	smtpPortRaw := strings.TrimSpace(os.Getenv("SMTP_PORT"))
	smtpPort, err := strconv.Atoi(smtpPortRaw)
	if err != nil || smtpPort < 1 || smtpPort > 65535 {
		return nil, nil, errors.New("SMTP_PORT: must be a valid TCP port (1-65535)")
	}
	mailer, err := auth.NewSMTPMailer(auth.SMTPConfig{
		Host: smtpHost,
		Port: smtpPort,
		From: os.Getenv("SMTP_FROM"),
		Log:  log,
	})
	if err != nil {
		return nil, nil, errors.New("SMTP configuration invalid")
	}

	hcaptchaSecret := strings.TrimSpace(os.Getenv("HCAPTCHA_SECRET"))
	if hcaptchaSecret == "" {
		return nil, nil, errors.New("HCAPTCHA_SECRET: required")
	}
	if env != config.EnvDev && hcaptchaSecret == auth.HCaptchaTestSecret {
		return nil, nil, errors.New("HCAPTCHA_SECRET: test secret is not allowed outside dev")
	}
	captcha := auth.NewHCaptchaVerifier(auth.HCaptchaConfig{
		Secret:          hcaptchaSecret,
		AllowTestSecret: env == config.EnvDev,
	})
	return mailer, captcha, nil
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	cfg, err := config.FromEnv()
	if err != nil {
		// ValidationError prints variable names and problem descriptions only, never secret values.
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	mailer, captcha, err := loadMailAndCaptchaFromEnv(cfg.Env, log)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	pool, err := openDB(context.Background(), cfg.DatabaseURL)
	if err != nil {
		log.Error("system_event", "event", "db_connect_failed", "err", err.Error())
		fmt.Fprintln(os.Stderr, "database connection failed")
		os.Exit(1)
	}
	defer pool.Close()

	app := newApp(cfg, pool, captcha, mailer, log)

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           app.routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}

	stop, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	go func() {
		log.Info("system_event", "event", "startup", "env", string(cfg.Env), "addr", cfg.Addr)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("system_event", "event", "listen_failed", "err", err.Error())
			cancel()
		}
	}()

	<-stop.Done()
	log.Info("system_event", "event", "shutdown_started")
	ctx, done := context.WithTimeout(context.Background(), 10*time.Second)
	defer done()
	if err := srv.Shutdown(ctx); err != nil {
		log.Error("system_event", "event", "shutdown_failed", "err", err.Error())
		pool.Close()
		os.Exit(1)
	}
	pool.Close()
	log.Info("system_event", "event", "shutdown_complete")
}
