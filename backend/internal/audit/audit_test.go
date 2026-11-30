package audit

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"serein/backend/internal/crypto"
	"serein/backend/internal/testdb"
)

// Integration tests need a PostgreSQL SUPERUSER URL in SEREIN_TEST_ADMIN_URL (they create and drop their own
// databases and run the real migrations). Without it they are skipped, so plain `go test ./...` stays green.
//
//	SEREIN_TEST_ADMIN_URL="postgres://postgres:pw@localhost:5432/postgres" go test ./internal/audit/

type testEnv struct {
	app   *pgxpool.Pool // the runtime role serein_app: what the API really uses
	admin *pgxpool.Pool // superuser, only to tamper and to inspect
	keys  *crypto.KeyRing
	logs  *strings.Builder
	lg    *Logger
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%x", b)
}

func newKeyRing(t testing.TB, id string) *crypto.KeyRing {
	t.Helper()
	for {
		k := make([]byte, crypto.KeySize)
		_, _ = rand.Read(k)
		if crypto.CheckKeyMaterial(k, crypto.KeySize) != nil {
			continue
		}
		r, err := crypto.NewKeyRing(id, map[string][]byte{id: k})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
}

func newEnv(t *testing.T) *testEnv {
	t.Helper()
	db := testdb.New(t)
	logs := &strings.Builder{}
	keys := newKeyRing(t, "k1")
	return &testEnv{app: db.App, admin: db.Admin, keys: keys, logs: logs, lg: New(db.App, keys, slog.New(slog.NewTextHandler(logs, nil)))}
}

func (e *testEnv) count(t *testing.T) int {
	t.Helper()
	var n int
	if err := e.admin.QueryRow(context.Background(), `SELECT count(*) FROM audit_events`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (e *testEnv) record(t *testing.T, ev Event) int64 {
	t.Helper()
	id, err := e.lg.Record(context.Background(), ev)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func (e *testEnv) mustBeValid(t *testing.T) Verification {
	t.Helper()
	v, err := e.lg.Verify(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !v.Valid {
		t.Fatalf("chain should be valid: %+v", v)
	}
	return v
}

func ok(action string) Event {
	return Event{ActorName: "tester", Action: action, Outcome: OutcomeSuccess, CorrelationID: "c-" + randHex(4)}
}

func pgCode(err error) string {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

func TestRecordSealsDetailsAndChainVerifies(t *testing.T) {
	e := newEnv(t)
	marker := "PLAINTEXT-MARKER-" + randHex(8)
	for i := 0; i < 5; i++ {
		ev := ok("auth.login")
		ev.Details = map[string]any{"marker_field": marker, "n": i}
		ev.IP = netip.MustParseAddr("203.0.113.7")
		e.record(t, ev)
	}
	if v := e.mustBeValid(t); v.EventsChecked != 5 {
		t.Fatalf("checked %d events, want 5", v.EventsChecked)
	}
	var plaintextVisible bool
	if err := e.admin.QueryRow(context.Background(),
		`SELECT coalesce(bool_or(position(convert_to($1, 'UTF8') in details_enc) > 0 OR position(convert_to($2, 'UTF8') in details_enc) > 0), false) FROM audit_events`,
		marker, "marker_field").Scan(&plaintextVisible); err != nil {
		t.Fatal(err)
	}
	if plaintextVisible {
		t.Fatal("details are readable in the raw bytes of the table: not encrypted")
	}
	var dump string // and the other columns must not contain it either
	if err := e.admin.QueryRow(context.Background(), `SELECT string_agg(t::text, ' ') FROM audit_events t`).Scan(&dump); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(dump, marker) {
		t.Fatal("marker leaked into a plain column")
	}
	var keyID string
	var encLen int
	if err := e.admin.QueryRow(context.Background(), `SELECT key_id, length(details_enc) FROM audit_events WHERE id = 1`).Scan(&keyID, &encLen); err != nil || keyID != "k1" || encLen < 90 {
		t.Fatalf("key_id=%q len=%d err=%v", keyID, encLen, err)
	}
}

func TestListDecryptsFiltersAndPaginates(t *testing.T) {
	e := newEnv(t)
	actorA, actorB := "11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222"
	mk := func(actor, action string, o Outcome) Event {
		return Event{ActorID: actor, ActorName: "n", Action: action, Outcome: o, Details: map[string]any{"who": actor[:1], "count": 3}}
	}
	e.record(t, mk(actorA, "auth.login", OutcomeSuccess))
	e.record(t, mk(actorA, "auth.login.failed", OutcomeFailure))
	e.record(t, mk(actorB, "role.request.approve", OutcomeDenied))
	cut := time.Now()
	time.Sleep(20 * time.Millisecond)
	e.record(t, mk(actorB, "auth.login", OutcomeSuccess))
	e.record(t, mk(actorB, "task.create", OutcomeSuccess))

	ctx := context.Background()
	all, err := e.lg.List(ctx, Filter{})
	if err != nil || len(all) != 5 {
		t.Fatalf("list all: %d events, err=%v", len(all), err)
	}
	if all[0].ID != 5 || all[4].ID != 1 {
		t.Fatalf("not newest-first: %d..%d", all[0].ID, all[4].ID)
	}
	if all[0].Details["who"] != "2" || all[0].Details["count"] != float64(3) || all[0].ActorID != actorB {
		t.Fatalf("details/actor not round-tripped: %+v", all[0])
	}
	check := func(name string, f Filter, want int) {
		got, err := e.lg.List(ctx, f)
		if err != nil || len(got) != want {
			t.Errorf("%s: %d events (want %d), err=%v", name, len(got), want, err)
		}
	}
	check("by outcome", Filter{Outcome: OutcomeDenied}, 1)
	check("by actor", Filter{ActorID: actorA}, 2)
	check("by prefix auth.login", Filter{ActionPrefix: "auth.login"}, 3)
	check("underscore is not a wildcard", Filter{ActionPrefix: "auth_login"}, 0)
	if _, err := e.lg.List(ctx, Filter{ActionPrefix: "%"}); !errors.Is(err, ErrInvalidEvent) {
		t.Errorf("a prefix containing LIKE wildcards must be rejected, got %v", err)
	}
	check("from cut", Filter{From: cut}, 2)
	check("to cut", Filter{To: cut}, 3)
	if _, err := e.lg.List(ctx, Filter{ActorID: "not-a-uuid"}); !errors.Is(err, ErrInvalidEvent) {
		t.Error("bad actor id accepted")
	}
	page1, _ := e.lg.List(ctx, Filter{Limit: 2})
	page2, _ := e.lg.List(ctx, Filter{Limit: 2, Before: page1[len(page1)-1].ID})
	page3, _ := e.lg.List(ctx, Filter{Limit: 2, Before: page2[len(page2)-1].ID})
	if len(page1) != 2 || len(page2) != 2 || len(page3) != 1 || page1[0].ID != 5 || page3[0].ID != 1 {
		t.Fatalf("pagination wrong: %d/%d/%d", len(page1), len(page2), len(page3))
	}
}

func TestSecretsAreRedactedBeforeTheyReachTheDatabase(t *testing.T) {
	e := newEnv(t)
	pw, tok := "hunter2-"+randHex(6), strings.Repeat("Z", 43)
	jwt := "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiIxMjMifQ.c2ln" + randHex(4)
	ev := ok("auth.password.change")
	ev.Details = map[string]any{"password": pw, "new_password": pw + "x", "nested": map[string]any{"api_key": tok}, "header": "Bearer " + jwt,
		"refresh": tok, "note": jwt, "attempts_count": 3, "result": "fine"}
	id := e.record(t, ev)
	got, err := e.lg.List(context.Background(), Filter{})
	if err != nil || len(got) != 1 || got[0].ID != id {
		t.Fatal(err)
	}
	d := got[0].Details
	if d["password"] != Redacted || d["new_password"] != Redacted || d["header"] != Redacted || d["refresh"] != Redacted || d["note"] != Redacted ||
		d["nested"].(map[string]any)["api_key"] != Redacted || d["attempts_count"] != float64(3) || d["result"] != "fine" {
		t.Fatalf("details not scrubbed as expected: %v", d)
	}
	logged := e.logs.String()
	if !strings.Contains(logged, "redacted") || !strings.Contains(logged, "password") {
		t.Fatalf("expected a warning naming the keys: %q", logged)
	}
	for _, secret := range []string{pw, tok, jwt} {
		if strings.Contains(logged, secret) {
			t.Fatalf("log contains a secret value: %q", logged)
		}
	}
}

func TestInvalidEventsAreRejectedAndNothingIsInserted(t *testing.T) {
	e := newEnv(t)
	bad := []Event{
		{Action: "Bad Action", Outcome: OutcomeSuccess}, {Action: "ab", Outcome: OutcomeSuccess}, {Action: "UPPER.case", Outcome: OutcomeSuccess},
		{Action: strings.Repeat("a", 81), Outcome: OutcomeSuccess}, {Action: "x'; DROP TABLE audit_events;--", Outcome: OutcomeSuccess},
		{Action: "auth.login", Outcome: "great"}, {Action: "auth.login", Outcome: ""},
		{Action: "auth.login", Outcome: OutcomeSuccess, ActorID: "not-a-uuid"},
		{Action: "auth.login", Outcome: OutcomeSuccess, Details: map[string]any{"big": strings.Repeat("x", MaxDetailsBytes+1)}},
		{Action: "auth.login", Outcome: OutcomeSuccess, Details: map[string]any{"bad": make(chan int)}},
	}
	for i, ev := range bad {
		if _, err := e.lg.Record(context.Background(), ev); !errors.Is(err, ErrInvalidEvent) {
			t.Errorf("case %d accepted or wrong error: %v", i, err)
		}
	}
	if n := e.count(t); n != 0 {
		t.Fatalf("%d rows inserted by rejected events", n)
	}
}

func TestHostileFreeTextIsStoredSafelyAndNeverBlocksTheAuditWrite(t *testing.T) {
	e := newEnv(t)
	ev := ok("auth.login.failed")
	ev.ActorName = "'); DROP TABLE audit_events; --"
	ev.UserAgent = "Mozilla\x00/5.0\r\nX-Forged: yes " + strings.Repeat("A", 5000) + "\xff\xfe"
	ev.Resource = "user:\x00" + strings.Repeat("é", 500)
	ev.CorrelationID = strings.Repeat("c", 500)
	if _, err := e.lg.Record(context.Background(), ev); err != nil {
		t.Fatalf("hostile free text blocked the audit write (an attacker could dodge the log): %v", err)
	}
	got, _ := e.lg.List(context.Background(), Filter{})
	if len(got) != 1 {
		t.Fatal("event missing")
	}
	g := got[0]
	if g.ActorName != "'); DROP TABLE audit_events; --" {
		t.Errorf("SQL text must be stored literally, got %q", g.ActorName)
	}
	if strings.ContainsAny(g.UserAgent, "\x00\r\n") || len(g.UserAgent) > 256 || strings.Contains(g.Resource, "\x00") || len(g.Resource) > 200 || len(g.CorrelationID) > 64 {
		t.Errorf("not sanitised/truncated: ua=%d res=%d corr=%d", len(g.UserAgent), len(g.Resource), len(g.CorrelationID))
	}
	e.mustBeValid(t)
}

func TestRecordWithoutDetailsStoresNull(t *testing.T) {
	e := newEnv(t)
	e.record(t, ok("auth.logout"))
	var nulls bool
	if err := e.admin.QueryRow(context.Background(), `SELECT details_enc IS NULL AND key_id IS NULL FROM audit_events WHERE id = 1`).Scan(&nulls); err != nil || !nulls {
		t.Fatalf("expected NULL details and key_id: %v %v", nulls, err)
	}
	got, _ := e.lg.List(context.Background(), Filter{})
	if got[0].Details != nil || got[0].DetailsUnreadable {
		t.Fatal("no-details event must list with nil details")
	}
}

func TestConcurrentRecordKeepsOneValidChain(t *testing.T) {
	e := newEnv(t)
	const writers, each = 8, 25
	var wg sync.WaitGroup
	errs := make(chan error, writers*each)
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < each; i++ {
				ev := ok("test.concurrent")
				ev.Details = map[string]any{"w": w, "i": i}
				if _, err := e.lg.Record(context.Background(), ev); err != nil {
					errs <- err
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	v := e.mustBeValid(t)
	var n, max, min int64
	if err := e.admin.QueryRow(context.Background(), `SELECT count(*), max(id), min(id) FROM audit_events`).Scan(&n, &max, &min); err != nil {
		t.Fatal(err)
	}
	if n != writers*each || max != n || min != 1 || v.EventsChecked != n {
		t.Fatalf("count=%d min=%d max=%d checked=%d: ids are not contiguous", n, min, max, v.EventsChecked)
	}
}

func TestTamperingIsDetected(t *testing.T) {
	seed := func(t *testing.T) *testEnv {
		e := newEnv(t)
		for i := 0; i < 5; i++ {
			e.record(t, ok("test.seed"))
		}
		e.mustBeValid(t)
		return e
	}
	tamper := func(t *testing.T, e *testEnv, sql string) {
		t.Helper()
		ctx := context.Background()
		for _, q := range []string{`ALTER TABLE audit_events DISABLE TRIGGER audit_events_no_change`, sql, `ALTER TABLE audit_events ENABLE TRIGGER audit_events_no_change`} {
			if _, err := e.admin.Exec(ctx, q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
	}
	verify := func(t *testing.T, e *testEnv) Verification {
		v, err := e.lg.Verify(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	t.Run("edited row", func(t *testing.T) {
		e := seed(t)
		tamper(t, e, `UPDATE audit_events SET action = 'x.tampered' WHERE id = 3`)
		if v := verify(t, e); v.Valid || v.FirstBrokenID == nil || *v.FirstBrokenID != 3 {
			t.Fatalf("edit of row 3 not pinpointed: %+v", v)
		}
	})
	t.Run("deleted middle row", func(t *testing.T) {
		e := seed(t)
		tamper(t, e, `DELETE FROM audit_events WHERE id = 3`)
		if v := verify(t, e); v.Valid || v.FirstBrokenID == nil {
			t.Fatalf("deletion not detected: %+v", v)
		}
	})
	t.Run("deleted last row", func(t *testing.T) {
		e := seed(t)
		tamper(t, e, `DELETE FROM audit_events WHERE id = 5`)
		if v := verify(t, e); v.Valid || v.Reason == "" {
			t.Fatalf("tail truncation not detected: %+v", v)
		}
	})
	t.Run("ciphertext flipped", func(t *testing.T) {
		e := newEnv(t)
		ev := ok("test.seed")
		ev.Details = map[string]any{"k": "v"}
		e.record(t, ev)
		tamper(t, e, `UPDATE audit_events SET details_enc = set_byte(details_enc, 60, get_byte(details_enc, 60) # 1) WHERE id = 1`)
		if v := verify(t, e); v.Valid || v.FirstBrokenID == nil || *v.FirstBrokenID != 1 {
			t.Fatalf("ciphertext edit not detected by the chain: %+v", v)
		}
		got, err := e.lg.List(context.Background(), Filter{})
		if err != nil || len(got) != 1 || !got[0].DetailsUnreadable || got[0].Details != nil {
			t.Fatalf("tampered ciphertext must list as unreadable, not as data: %+v %v", got, err)
		}
	})
	t.Run("the runtime role cannot do any of it", func(t *testing.T) {
		e := seed(t)
		ctx := context.Background()
		for _, q := range []string{`UPDATE audit_events SET action = 'x.y' WHERE id = 1`, `DELETE FROM audit_events WHERE id = 1`, `TRUNCATE audit_events`,
			`UPDATE audit_chain_head SET last_event_id = 0`, `DELETE FROM audit_chain_head`, `INSERT INTO audit_chain_head (id, last_event_id, last_hash) VALUES (2, 0, decode(repeat('00',32),'hex'))`} {
			if _, err := e.app.Exec(ctx, q); pgCode(err) != "42501" {
				t.Errorf("%q: expected permission denied (42501), got %v", q, err)
			}
		}
		if _, err := e.app.Exec(ctx, `SELECT * FROM audit_chain_head`); err != nil {
			t.Errorf("the runtime role may READ the chain head (by design): %v", err)
		}
		e.mustBeValid(t)
	})
	t.Run("the runtime role cannot forge id, time or hash", func(t *testing.T) {
		e := seed(t)
		ctx := context.Background()
		_, err := e.app.Exec(ctx, `INSERT INTO audit_events (id, ts, actor_name, action, outcome, prev_hash, hash)
			VALUES (999, '2000-01-01', 'forger', 'x.forged', 'success', decode(repeat('00',32),'hex'), decode(repeat('ab',32),'hex'))`)
		if err != nil {
			t.Fatalf("insert should be accepted and then overridden by the trigger: %v", err)
		}
		var id int64
		var ts time.Time
		if err := e.admin.QueryRow(ctx, `SELECT id, ts FROM audit_events WHERE actor_name = 'forger'`).Scan(&id, &ts); err != nil {
			t.Fatal(err)
		}
		if id != 6 || ts.Year() < 2026 {
			t.Fatalf("forged values survived: id=%d ts=%v", id, ts)
		}
		e.mustBeValid(t)
	})
}

func TestCheckpointAndRollbackBehaviour(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		e.record(t, ok("test.seed"))
	}
	cp, err := e.lg.TakeCheckpoint(ctx)
	if err != nil || cp.LastEventID != 3 || len(cp.LastHashHex) != 64 || cp.TakenAt.IsZero() {
		t.Fatalf("checkpoint wrong: %+v %v", cp, err)
	}
	for _, q := range []string{`DELETE FROM audit_checkpoints`, `UPDATE audit_checkpoints SET last_event_id = 0`} {
		if _, err := e.app.Exec(ctx, q); pgCode(err) != "42501" {
			t.Errorf("%q: expected 42501, got %v", q, err)
		}
	}
	// An audit entry written inside a transaction disappears with it, and the chain stays contiguous.
	tx, err := e.app.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := New(tx, e.keys, nil).Record(ctx, ok("test.rolled.back")); err != nil {
		t.Fatal(err)
	}
	_ = tx.Rollback(ctx)
	next := e.record(t, ok("test.after.rollback"))
	if next != 4 || e.count(t) != 4 {
		t.Fatalf("rollback left a gap or a ghost: next id %d, rows %d", next, e.count(t))
	}
	e.mustBeValid(t)
}

func TestDetailsUnreadableWithoutTheRightKey(t *testing.T) {
	e := newEnv(t)
	ev := ok("test.seed")
	ev.Details = map[string]any{"a": 1}
	e.record(t, ev)
	for name, other := range map[string]*crypto.KeyRing{"same id, different key": newKeyRing(t, "k1"), "different id": newKeyRing(t, "k9")} {
		got, err := New(e.app, other, nil).List(context.Background(), Filter{})
		if err != nil || len(got) != 1 || !got[0].DetailsUnreadable || got[0].Details != nil {
			t.Errorf("%s: want unreadable details without an error, got %+v err=%v", name, got, err)
		}
	}
}
