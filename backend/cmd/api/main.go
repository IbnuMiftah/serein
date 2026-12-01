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
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"serein/backend/internal/audit"
	"serein/backend/internal/auth"
	"serein/backend/internal/config"
	"serein/backend/internal/httpx"
	"serein/backend/internal/rbac"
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
		audDB  audit.DB
		authDB auth.DB
		rbacDB rbac.DB
	)
	if pool != nil {
		audDB = pool
		authDB = pool
		rbacDB = pool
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

	return &App{
		Config:       cfg,
		Pool:         pool,
		Audit:        aud,
		Authz:        authz,
		Register:     reg,
		Login:        loginSvc,
		Sessions:     sessionSvc,
		RoleRequests: roleReqSvc,
		Log:          log,
	}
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

	return httpx.Baseline(a.Log, rt)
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
