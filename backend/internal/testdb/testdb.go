package testdb

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Env is a fresh, fully migrated database.
type Env struct {
	App   *pgxpool.Pool // the runtime role serein_app (via SET ROLE): what the API really has
	Admin *pgxpool.Pool // superuser, for setup and tampering
	Name  string        // database name
}

// New creates the database, applies every *.up.sql migration, and drops the database when the test ends.
func New(t testing.TB) *Env {
	t.Helper()
	adminURL := os.Getenv("SEREIN_TEST_ADMIN_URL")
	if adminURL == "" {
		t.Skip("SEREIN_TEST_ADMIN_URL not set: skipping PostgreSQL integration test")
	}
	ctx := context.Background()
	maint, err := pgxpool.New(ctx, adminURL)
	if err != nil {
		t.Fatalf("testdb: connecting to %q failed: %v", "SEREIN_TEST_ADMIN_URL", err)
	}
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	name := fmt.Sprintf("serein_test_%x", b)
	if _, err := maint.Exec(ctx, "CREATE DATABASE "+name); err != nil {
		maint.Close()
		t.Fatalf("testdb: CREATE DATABASE: %v", err)
	}
	cfg, _ := pgxpool.ParseConfig(adminURL)
	cfg.ConnConfig.Database = name
	cfg.MaxConns = 16
	admin, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range migrationFiles(t) {
		sqlText, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := admin.Exec(ctx, string(sqlText)); err != nil {
			t.Fatalf("testdb: migration %s: %v", filepath.Base(f), err)
		}
	}
	// Authenticate like the admin pool, then drop to the least-privilege role. We deliberately do NOT log in
	// as serein_app: roles are cluster-wide and changing its password would break a developer's real database.
	appCfg, _ := pgxpool.ParseConfig(adminURL)
	appCfg.ConnConfig.Database = name
	appCfg.MaxConns = 16
	appCfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		_, err := c.Exec(ctx, "SET ROLE serein_app")
		return err
	}
	app, err := pgxpool.NewWithConfig(ctx, appCfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		app.Close()
		admin.Close()
		_, _ = maint.Exec(ctx, "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
		maint.Close()
	})
	return &Env{App: app, Admin: admin, Name: name}
}

func migrationFiles(t testing.TB) []string {
	t.Helper()
	_, thisFile, _, _ := runtime.Caller(0)
	dir := filepath.Join(filepath.Dir(thisFile), "..", "..", "migrations")
	files, err := filepath.Glob(filepath.Join(dir, "*.up.sql"))
	if err != nil || len(files) == 0 {
		t.Fatalf("testdb: no migrations found in %s", dir)
	}
	sort.Strings(files)
	return files
}
