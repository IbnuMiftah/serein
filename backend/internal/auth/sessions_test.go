package auth

import (
	"context"
	"encoding/hex"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"serein/backend/internal/audit"
)

func TestSessionLifecycleAndReuseDetection(t *testing.T) {
	h := newSessionHarness(t)
	ctx := context.Background()
	t0 := h.clock.Now()
	userID := insertUser(t, h.env.Admin, "alice@example.com", "active", t0)
	meta := SessionMeta{IP: netip.MustParseAddr("198.51.100.7"), UserAgent: "SereinAndroid/1.0"}

	// Create
	pair1, err := h.svc.Create(ctx, userID, meta)
	if err != nil {
		t.Fatal(err)
	}
	if pair1.TokenType != "Bearer" || pair1.AccessExpiresIn != 600 || pair1.RefreshExpiresIn != 1800 {
		t.Fatalf("unexpected token pair metadata: %+v", pair1)
	}

	// Validate
	claims1, err := h.svc.Validate(ctx, pair1.AccessToken)
	if err != nil {
		t.Fatalf("Validate failed: %v", err)
	}
	if claims1.UserID != userID || claims1.SessionID == "" || claims1.TokenID == "" {
		t.Fatalf("unexpected claims: %+v", claims1)
	}

	// Refresh
	h.clock.Advance(5 * time.Minute)
	pair2, err := h.svc.Refresh(ctx, pair1.RefreshToken, meta)
	if err != nil {
		t.Fatalf("Refresh failed: %v", err)
	}
	claims2, err := h.svc.Validate(ctx, pair2.AccessToken)
	if err != nil {
		t.Fatalf("Validate on refreshed access token failed: %v", err)
	}
	if claims2.SessionID != claims1.SessionID {
		t.Fatalf("refresh changed session id: %s -> %s", claims1.SessionID, claims2.SessionID)
	}

	// Re-presenting the old refresh token is reuse.
	h.clock.Advance(time.Minute)
	if _, err := h.svc.Refresh(ctx, pair1.RefreshToken, meta); !errors.Is(err, ErrTokenReuse) {
		t.Fatalf("expected ErrTokenReuse, got %v", err)
	}

	// Session must be revoked in DB with refresh_reuse (committed, not rolled back).
	var revokedReason *string
	if err := h.env.Admin.QueryRow(ctx, `SELECT revoked_reason FROM sessions WHERE id = $1::uuid`, claims1.SessionID).Scan(&revokedReason); err != nil {
		t.Fatal(err)
	}
	if revokedReason == nil || *revokedReason != string(RevokeReasonRefreshReuse) {
		t.Fatalf("expected revoked_reason=%q, got %v", RevokeReasonRefreshReuse, revokedReason)
	}

	// The new refresh token and both access tokens must now be unusable.
	if _, err := h.svc.Refresh(ctx, pair2.RefreshToken, meta); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("new refresh token after reuse must fail with ErrInvalidToken, got %v", err)
	}
	if _, err := h.svc.Validate(ctx, pair1.AccessToken); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("old access token after reuse must fail with ErrInvalidToken, got %v", err)
	}
	if _, err := h.svc.Validate(ctx, pair2.AccessToken); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("new access token after reuse must fail with ErrInvalidToken, got %v", err)
	}

	// Audit event auth.refresh.reuse_detected must exist with actor and session id.
	events, err := h.aud.List(ctx, audit.Filter{ActionPrefix: "auth.refresh.reuse_detected"})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("expected 1 reuse audit event, got %d", len(events))
	}
	ev := events[0]
	if ev.Outcome != audit.OutcomeDenied || ev.ActorID != userID || ev.Details["session_id"] != claims1.SessionID {
		t.Fatalf("unexpected reuse audit event: %+v", ev)
	}

	// Unknown refresh token returns ErrInvalidToken and records denied audit with no actor.
	if _, err := h.svc.Refresh(ctx, "completely-unknown-refresh-token", meta); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for unknown token, got %v", err)
	}
	refEvents, err := h.aud.List(ctx, audit.Filter{ActionPrefix: "auth.token.refresh", Outcome: audit.OutcomeDenied})
	if err != nil {
		t.Fatal(err)
	}
	foundAnon := false
	for _, e := range refEvents {
		if e.ActorID == "" {
			foundAnon = true
			break
		}
	}
	if !foundAnon {
		t.Fatalf("expected denied auth.token.refresh audit event with empty actor, got %+v", refEvents)
	}
}

func TestConcurrentRefreshExactlyOneWinsAndRevokesFamily(t *testing.T) {
	h := newSessionHarness(t)
	ctx := context.Background()
	userID := insertUser(t, h.env.Admin, "race@example.com", "active", h.clock.Now())

	pair, err := h.svc.Create(ctx, userID, SessionMeta{})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := h.svc.Validate(ctx, pair.AccessToken)
	if err != nil {
		t.Fatal(err)
	}

	const workers = 10
	start := make(chan struct{})
	var (
		wg        sync.WaitGroup
		mu        sync.Mutex
		successes int
		reuses    int
		otherErrs []error
		winner    TokenPair
	)
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			<-start
			got, err := h.svc.Refresh(ctx, pair.RefreshToken, SessionMeta{})
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				successes++
				winner = got
			case errors.Is(err, ErrTokenReuse):
				reuses++
			default:
				otherErrs = append(otherErrs, err)
			}
		}()
	}
	close(start)
	wg.Wait()

	if successes != 1 || reuses != workers-1 || len(otherErrs) != 0 {
		t.Fatalf("expected 1 success and %d reuses, got successes=%d reuses=%d other=%v", workers-1, successes, reuses, otherErrs)
	}

	var reason *string
	if err := h.env.Admin.QueryRow(ctx, `SELECT revoked_reason FROM sessions WHERE id = $1::uuid`, claims.SessionID).Scan(&reason); err != nil {
		t.Fatal(err)
	}
	if reason == nil || *reason != string(RevokeReasonRefreshReuse) {
		t.Fatalf("expected session revoked with refresh_reuse, got %v", reason)
	}
	if _, err := h.svc.Validate(ctx, winner.AccessToken); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("winner access token must be invalid after concurrent reuse, got %v", err)
	}
}

func TestSessionIdleAndAbsoluteTimeouts(t *testing.T) {
	h := newSessionHarness(t)
	ctx := context.Background()
	userID := insertUser(t, h.env.Admin, "timeouts@example.com", "active", h.clock.Now())

	// Idle timeout: +29m succeeds and extends; +31m fails.
	pair, err := h.svc.Create(ctx, userID, SessionMeta{})
	if err != nil {
		t.Fatal(err)
	}
	h.clock.Advance(29 * time.Minute)
	pair, err = h.svc.Refresh(ctx, pair.RefreshToken, SessionMeta{})
	if err != nil {
		t.Fatalf("refresh at +29m must succeed: %v", err)
	}
	h.clock.Advance(29 * time.Minute)
	pair, err = h.svc.Refresh(ctx, pair.RefreshToken, SessionMeta{})
	if err != nil {
		t.Fatalf("second refresh at +29m must succeed (idle extended): %v", err)
	}
	h.clock.Advance(31 * time.Minute)
	if _, err := h.svc.Refresh(ctx, pair.RefreshToken, SessionMeta{}); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("refresh at +31m idle must fail with ErrInvalidToken, got %v", err)
	}

	// Absolute timeout: keep refreshing every 20m until 12h is reached.
	pairAbs, err := h.svc.Create(ctx, userID, SessionMeta{})
	if err != nil {
		t.Fatal(err)
	}
	claimsAbs, err := h.svc.Validate(ctx, pairAbs.AccessToken)
	if err != nil {
		t.Fatal(err)
	}

	// 35 steps * 20m = 11h40m (all strictly before 12h).
	for i := 1; i <= 35; i++ {
		h.clock.Advance(20 * time.Minute)
		pairAbs, err = h.svc.Refresh(ctx, pairAbs.RefreshToken, SessionMeta{})
		if err != nil {
			t.Fatalf("refresh %d (%dm) before absolute limit failed: %v", i, i*20, err)
		}
	}
	// At 11h40m only 20m remain before the 12h absolute limit.
	if pairAbs.RefreshExpiresIn != 20*60 {
		t.Fatalf("expected RefreshExpiresIn capped at 1200s near absolute limit, got %d", pairAbs.RefreshExpiresIn)
	}

	// Advancing another 20m hits exactly 12h -> must fail and mark session expired.
	h.clock.Advance(20 * time.Minute)
	if _, err := h.svc.Refresh(ctx, pairAbs.RefreshToken, SessionMeta{}); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("refresh at 12h absolute limit must fail with ErrInvalidToken, got %v", err)
	}
	var reason *string
	if err := h.env.Admin.QueryRow(ctx, `SELECT revoked_reason FROM sessions WHERE id = $1::uuid`, claimsAbs.SessionID).Scan(&reason); err != nil {
		t.Fatal(err)
	}
	if reason == nil || *reason != string(RevokeReasonExpired) {
		t.Fatalf("expected session revoked_reason=%q, got %v", RevokeReasonExpired, reason)
	}
}

func TestStorageNoPlaintextTokensAndChainLength(t *testing.T) {
	h := newSessionHarness(t)
	ctx := context.Background()
	userID := insertUser(t, h.env.Admin, "storage@example.com", "active", h.clock.Now())

	const refreshes = 5
	pair, err := h.svc.Create(ctx, userID, SessionMeta{
		UserAgent: strings.Repeat("A", 350), // exercises 300-char truncation
	})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := h.svc.Validate(ctx, pair.AccessToken)
	if err != nil {
		t.Fatal(err)
	}
	secrets := []string{pair.AccessToken, pair.RefreshToken}
	for i := 0; i < refreshes; i++ {
		h.clock.Advance(2 * time.Minute)
		pair, err = h.svc.Refresh(ctx, pair.RefreshToken, SessionMeta{})
		if err != nil {
			t.Fatal(err)
		}
		secrets = append(secrets, pair.AccessToken, pair.RefreshToken)
	}

	// Verify every token_hash is 32 bytes.
	var badHashCount int
	if err := h.env.Admin.QueryRow(ctx, `SELECT count(*) FROM refresh_tokens WHERE octet_length(token_hash) <> 32`).Scan(&badHashCount); err != nil {
		t.Fatal(err)
	}
	if badHashCount != 0 {
		t.Fatalf("found %d refresh_tokens rows with token_hash length != 32", badHashCount)
	}

	// Verify replaced_by chain length == refreshes (refreshes+1 rows linked sequentially).
	rows, err := h.env.Admin.Query(ctx, `
		SELECT id::text, coalesce(replaced_by::text, '')
		  FROM refresh_tokens
		 WHERE session_id = $1::uuid
		 ORDER BY issued_at ASC`,
		claims.SessionID,
	)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	nextByID := map[string]string{}
	var firstID string
	for rows.Next() {
		var id, next string
		if err := rows.Scan(&id, &next); err != nil {
			t.Fatal(err)
		}
		if firstID == "" {
			firstID = id
		}
		nextByID[id] = next
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	links := 0
	for cur := firstID; nextByID[cur] != ""; cur = nextByID[cur] {
		links++
		if links > refreshes+1 {
			t.Fatal("cycle detected in replaced_by chain")
		}
	}
	if links != refreshes {
		t.Fatalf("expected replaced_by chain length %d, got %d", refreshes, links)
	}

	// Scan all text and bytea data across every table in public via static SQL (to_jsonb encodes both text and bytea).
	tableQueries := map[string]string{
		"users":                    `SELECT to_jsonb(t)::text FROM users t`,
		"credentials":              `SELECT to_jsonb(t)::text FROM credentials t`,
		"verification_codes":       `SELECT to_jsonb(t)::text FROM verification_codes t`,
		"login_throttle":           `SELECT to_jsonb(t)::text FROM login_throttle t`,
		"policy_acceptances":       `SELECT to_jsonb(t)::text FROM policy_acceptances t`,
		"sessions":                 `SELECT to_jsonb(t)::text FROM sessions t`,
		"refresh_tokens":           `SELECT to_jsonb(t)::text FROM refresh_tokens t`,
		"roles":                    `SELECT to_jsonb(t)::text FROM roles t`,
		"role_assignments":         `SELECT to_jsonb(t)::text FROM role_assignments t`,
		"role_change_requests":     `SELECT to_jsonb(t)::text FROM role_change_requests t`,
		"audit_events":             `SELECT to_jsonb(t)::text FROM audit_events t`,
		"audit_chain_head":         `SELECT to_jsonb(t)::text FROM audit_chain_head t`,
		"audit_checkpoints":        `SELECT to_jsonb(t)::text FROM audit_checkpoints t`,
		"mfa_totp":                 `SELECT to_jsonb(t)::text FROM mfa_totp t`,
		"mfa_backup_codes":         `SELECT to_jsonb(t)::text FROM mfa_backup_codes t`,
		"alerts":                   `SELECT to_jsonb(t)::text FROM alerts t`,
		"security_settings":        `SELECT to_jsonb(t)::text FROM security_settings t`,
		"security_setting_changes": `SELECT to_jsonb(t)::text FROM security_setting_changes t`,
		"tasks":                    `SELECT to_jsonb(t)::text FROM tasks t`,
		"task_attachments":         `SELECT to_jsonb(t)::text FROM task_attachments t`,
	}

	// Confirm our scan list covers every table in the public schema.
	tblRows, err := h.env.Admin.Query(ctx, `
		SELECT table_name FROM information_schema.tables
		 WHERE table_schema = 'public' AND table_type = 'BASE TABLE'`)
	if err != nil {
		t.Fatal(err)
	}
	defer tblRows.Close()
	for tblRows.Next() {
		var name string
		if err := tblRows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		if _, ok := tableQueries[name]; !ok {
			t.Fatalf("table %q missing from plaintext token scan", name)
		}
	}
	if err := tblRows.Err(); err != nil {
		t.Fatal(err)
	}

	for table, q := range tableQueries {
		r, err := h.env.Admin.Query(ctx, q)
		if err != nil {
			t.Fatalf("scan %s: %v", table, err)
		}
		for r.Next() {
			var rowJSON string
			if err := r.Scan(&rowJSON); err != nil {
				r.Close()
				t.Fatal(err)
			}
			for _, sec := range secrets {
				if strings.Contains(rowJSON, sec) || strings.Contains(rowJSON, hex.EncodeToString([]byte(sec))) {
					r.Close()
					t.Fatalf("plaintext token leaked in table %s", table)
				}
			}
		}
		if err := r.Err(); err != nil {
			r.Close()
			t.Fatal(err)
		}
		r.Close()
	}
}

func TestRevokeAllAndRevokeOthers(t *testing.T) {
	h := newSessionHarness(t)
	ctx := context.Background()
	t0 := h.clock.Now()
	userA := insertUser(t, h.env.Admin, "usera@example.com", "active", t0)
	userB := insertUser(t, h.env.Admin, "userb@example.com", "active", t0)

	p1, err := h.svc.Create(ctx, userA, SessionMeta{})
	if err != nil {
		t.Fatal(err)
	}
	p2, err := h.svc.Create(ctx, userA, SessionMeta{})
	if err != nil {
		t.Fatal(err)
	}
	p3, err := h.svc.Create(ctx, userA, SessionMeta{})
	if err != nil {
		t.Fatal(err)
	}
	pB, err := h.svc.Create(ctx, userB, SessionMeta{})
	if err != nil {
		t.Fatal(err)
	}

	c1, _ := h.svc.Validate(ctx, p1.AccessToken)
	c2, _ := h.svc.Validate(ctx, p2.AccessToken)
	c3, _ := h.svc.Validate(ctx, p3.AccessToken)

	// Revoke s1 via Logout first.
	if err := h.svc.Logout(ctx, c1.SessionID); err != nil {
		t.Fatal(err)
	}

	// RevokeOthers keeping s2 must revoke only s3 (s1 already revoked, s2 kept, userB untouched).
	n, err := h.svc.RevokeOthers(ctx, userA, c2.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("RevokeOthers: expected 1, got %d", n)
	}
	if _, err := h.svc.Validate(ctx, p3.AccessToken); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("s3 should be revoked, got %v", err)
	}
	if _, err := h.svc.Validate(ctx, p2.AccessToken); err != nil {
		t.Fatalf("kept session s2 should still be valid: %v", err)
	}

	// RevokeAll on userA with role_change must revoke only s2 (count = 1) and leave s1/s3 reasons intact.
	n, err = h.svc.RevokeAll(ctx, userA, RevokeReasonRoleChange)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("RevokeAll: expected 1, got %d", n)
	}
	if _, err := h.svc.Validate(ctx, p2.AccessToken); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("s2 should be revoked after RevokeAll, got %v", err)
	}
	if _, err := h.svc.Validate(ctx, pB.AccessToken); err != nil {
		t.Fatalf("userB session must remain unaffected: %v", err)
	}

	// Calling RevokeAll again must return 0.
	n, err = h.svc.RevokeAll(ctx, userA, RevokeReasonPasswordChange)
	if err != nil || n != 0 {
		t.Fatalf("second RevokeAll: expected (0, nil), got (%d, %v)", n, err)
	}

	// Invalid revoke reason must be rejected.
	if _, err := h.svc.RevokeAll(ctx, userA, RevokeReason("not_a_real_reason")); err == nil {
		t.Fatal("invalid revoke reason must return an error")
	}

	// Check each session kept its original revoked_reason.
	wantReasons := map[string]RevokeReason{
		c1.SessionID: RevokeReasonLogout,
		c2.SessionID: RevokeReasonRoleChange,
		c3.SessionID: RevokeReasonLogoutOthers,
	}
	for sid, want := range wantReasons {
		var got string
		if err := h.env.Admin.QueryRow(ctx, `SELECT revoked_reason FROM sessions WHERE id = $1::uuid`, sid).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != string(want) {
			t.Fatalf("session %s: expected reason %q, got %q", sid, want, got)
		}
	}
}

func TestRefreshRejectsDisabledUser(t *testing.T) {
	h := newSessionHarness(t)
	ctx := context.Background()
	userID := insertUser(t, h.env.Admin, "disabled@example.com", "active", h.clock.Now())

	pair, err := h.svc.Create(ctx, userID, SessionMeta{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.env.Admin.Exec(ctx, `UPDATE users SET status = 'disabled', disabled_at = $2 WHERE id = $1::uuid`, userID, h.clock.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.Refresh(ctx, pair.RefreshToken, SessionMeta{}); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("Refresh for disabled user must return ErrInvalidToken, got %v", err)
	}
}
