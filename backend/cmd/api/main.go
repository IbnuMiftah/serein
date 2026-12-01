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
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"serein/backend/internal/audit"
	"serein/backend/internal/config"
	"serein/backend/internal/httpx"
)

// App holds the wired runtime dependencies shared by HTTP handlers.
type App struct {
	Config *config.Config
	Pool   *pgxpool.Pool
	Audit  *audit.Logger
	Log    *slog.Logger
}

func newApp(cfg *config.Config, pool *pgxpool.Pool, log *slog.Logger) *App {
	if log == nil {
		log = slog.Default()
	}
	var keys = cfg.Keys
	return &App{
		Config: cfg,
		Pool:   pool,
		Audit:  audit.New(pool, keys, log),
		Log:    log,
	}
}

func (a *App) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		httpx.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	// Anything else: generic JSON error envelope, never Go's default plain-text responses.
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		httpx.WriteError(w, r, httpx.CodeNotFound)
	})
	return httpx.Baseline(a.Log, mux)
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

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))

	cfg, err := config.FromEnv()
	if err != nil {
		// ValidationError prints variable names and problem descriptions only, never secret values.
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

	app := newApp(cfg, pool, log)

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
