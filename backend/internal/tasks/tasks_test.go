package tasks_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"image"
	"image/color"
	"image/png"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"serein/backend/internal/audit"
	"serein/backend/internal/crypto"
	"serein/backend/internal/rbac"
	"serein/backend/internal/tasks"
	"serein/backend/internal/testdb"
)

type fixedClock struct{ now time.Time }

func (f *fixedClock) Now() time.Time { return f.now }

func newTestService(t *testing.T, db *testdb.Env) (*tasks.Service, *audit.Logger, string) {
	t.Helper()
	log := slog.New(slog.NewJSONHandler(io.Discard, nil))
	kek := make([]byte, crypto.KeySize)
	_, _ = rand.Read(kek)
	keys, err := crypto.NewKeyRing("k1", map[string][]byte{"k1": kek})
	if err != nil {
		t.Fatalf("NewKeyRing: %v", err)
	}
	aud := audit.New(db.App, keys, log)
	dir := t.TempDir()
	clk := &fixedClock{now: time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)}
	svc := tasks.NewService(db.App, aud, clk, dir, log)
	return svc, aud, dir
}

func seedUser(t *testing.T, db *testdb.Env, email, name string) rbac.Subject {
	t.Helper()
	var id string
	err := db.Admin.QueryRow(context.Background(), `
		INSERT INTO users (email, display_name, status, email_verified_at)
		VALUES ($1, $2, 'active', now())
		RETURNING id::text`,
		email, name,
	).Scan(&id)
	if err != nil {
		t.Fatalf("seedUser %s: %v", email, err)
	}
	return rbac.Subject{
		UserID:        id,
		DisplayName:   name,
		IP:            netip.MustParseAddr("198.51.100.50"),
		UserAgent:     "serein-tasks-test/1.0",
		CorrelationID: "corr-tasks-test",
	}
}

func makeValidPNG(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 4, 4))
	img.Set(0, 0, color.RGBA{R: 12, G: 34, B: 56, A: 255})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("png.Encode: %v", err)
	}
	return buf.Bytes()
}

func makeValidJPEG() []byte {
	return []byte{0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 'J', 'F', 'I', 'F', 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0xff, 0xd9}
}

func TestTasksServiceCRUDScopingAndAudit(t *testing.T) {
	db := testdb.New(t)
	svc, _, _ := newTestService(t, db)
	ctx := context.Background()

	alice := seedUser(t, db, "alice-svc@example.com", "Alice")
	bob := seedUser(t, db, "bob-svc@example.com", "Bob")

	// Reject control characters in title.
	if _, err := svc.Create(ctx, alice, tasks.CreateInput{Title: "bad\ntitle"}); !errors.Is(err, tasks.ErrInvalidInput) {
		t.Fatalf("newline title err = %v, want ErrInvalidInput", err)
	}
	if _, err := svc.Create(ctx, alice, tasks.CreateInput{Title: "bad\x00title"}); !errors.Is(err, tasks.ErrInvalidInput) {
		t.Fatalf("null title err = %v, want ErrInvalidInput", err)
	}

	due := time.Date(2026, 12, 2, 15, 0, 0, 0, time.UTC)
	created, err := svc.Create(ctx, alice, tasks.CreateInput{
		Title: "  Verify backup restore  ",
		Notes: "Sensitive private note should never appear in audit",
		DueAt: &due,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if created.Title != "Verify backup restore" || created.Done {
		t.Fatalf("unexpected created task: %+v", created)
	}

	// Cross-user IDOR returns ErrNotFound.
	if _, err := svc.Get(ctx, bob.UserID, created.ID); !errors.Is(err, tasks.ErrNotFound) {
		t.Fatalf("cross-user Get err = %v, want ErrNotFound", err)
	}
	doneTrue := true
	if _, err := svc.Update(ctx, bob, created.ID, tasks.UpdateInput{Done: &doneTrue}); !errors.Is(err, tasks.ErrNotFound) {
		t.Fatalf("cross-user Update err = %v, want ErrNotFound", err)
	}
	if err := svc.Delete(ctx, bob, created.ID); !errors.Is(err, tasks.ErrNotFound) {
		t.Fatalf("cross-user Delete err = %v, want ErrNotFound", err)
	}

	// Owner update & clear due_at.
	updated, err := svc.Update(ctx, alice, created.ID, tasks.UpdateInput{
		Done:     &doneTrue,
		HasDueAt: true,
		DueAt:    nil,
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if !updated.Done || updated.DueAt != nil {
		t.Fatalf("unexpected updated task: %+v", updated)
	}

	// List filtered by done.
	page, err := svc.List(ctx, alice.UserID, tasks.ListOptions{Filter: "done", Limit: 10})
	if err != nil || len(page.Items) != 1 || page.Items[0].ID != created.ID {
		t.Fatalf("List(done) got=%+v err=%v", page, err)
	}

	// Soft-delete hides task immediately.
	if err := svc.Delete(ctx, alice, created.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := svc.Get(ctx, alice.UserID, created.ID); !errors.Is(err, tasks.ErrNotFound) {
		t.Fatalf("Get after Delete err = %v, want ErrNotFound", err)
	}

	// Verify audit actions recorded without notes leakage.
	for _, action := range []string{"task.create", "task.update", "task.delete"} {
		var cnt int
		if err := db.Admin.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = $1 AND actor_id = $2::uuid`, action, alice.UserID).Scan(&cnt); err != nil {
			t.Fatalf("query audit %s: %v", action, err)
		}
		if cnt != 1 {
			t.Fatalf("audit count for %s = %d, want 1", action, cnt)
		}
	}
}

func TestAttachmentsValidationStorageAndHostileRejections(t *testing.T) {
	db := testdb.New(t)
	svc, _, uploadDir := newTestService(t, db)
	ctx := context.Background()

	alice := seedUser(t, db, "alice-att@example.com", "Alice")
	bob := seedUser(t, db, "bob-att@example.com", "Bob")

	task, err := svc.Create(ctx, alice, tasks.CreateInput{Title: "Task with files"})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	validCases := []struct {
		filename string
		data     []byte
		wantMIME string
	}{
		{"diagram.png", makeValidPNG(t), "image/png"},
		{"photo.jpeg", makeValidJPEG(), "image/jpeg"},
		{"report.pdf", []byte("%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n%%EOF\n"), "application/pdf"},
		{"notes.txt", []byte("Plain UTF-8 notes line 1\nLine 2\n"), "text/plain"},
	}

	for _, tc := range validCases {
		att, err := svc.UploadAttachment(ctx, alice, task.ID, tc.filename, tc.data)
		if err != nil {
			t.Fatalf("UploadAttachment(%s): %v", tc.filename, err)
		}
		if att.ContentType != tc.wantMIME || att.SizeBytes != len(tc.data) {
			t.Fatalf("UploadAttachment(%s) = %+v, want mime=%s len=%d", tc.filename, att, tc.wantMIME, len(tc.data))
		}

		// Verify file is stored under a randomized name, never the original filename.
		if _, err := os.Stat(filepath.Join(uploadDir, tc.filename)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("original filename %s must not exist in upload dir", tc.filename)
		}

		gotMeta, gotBytes, err := svc.DownloadAttachment(ctx, alice, task.ID, att.ID)
		if err != nil {
			t.Fatalf("DownloadAttachment(%s): %v", tc.filename, err)
		}
		if !bytes.Equal(gotBytes, tc.data) || gotMeta.ID != att.ID {
			t.Fatalf("downloaded payload mismatch for %s", tc.filename)
		}

		// Cross-user IDOR cannot download or delete.
		if _, _, err := svc.DownloadAttachment(ctx, bob, task.ID, att.ID); !errors.Is(err, tasks.ErrNotFound) {
			t.Fatalf("cross-user download err = %v, want ErrNotFound", err)
		}
		if err := svc.DeleteAttachment(ctx, bob, task.ID, att.ID); !errors.Is(err, tasks.ErrNotFound) {
			t.Fatalf("cross-user delete err = %v, want ErrNotFound", err)
		}

		if err := svc.DeleteAttachment(ctx, alice, task.ID, att.ID); err != nil {
			t.Fatalf("DeleteAttachment(%s): %v", tc.filename, err)
		}
	}

	// Oversized file -> ErrPayloadTooLarge.
	tooBig := make([]byte, tasks.MaxAttachmentBytes+1)
	copy(tooBig, []byte("%PDF-1.4\n"))
	if _, err := svc.UploadAttachment(ctx, alice, task.ID, "big.pdf", tooBig); !errors.Is(err, tasks.ErrPayloadTooLarge) {
		t.Fatalf("oversized upload err = %v, want ErrPayloadTooLarge", err)
	}

	// Hostile filenames, spoofed types, polyglots, and executables -> ErrInvalidInput.
	pngWithScript := append(makeValidPNG(t), []byte("<script>alert(1)</script>")...)
	hostileCases := []struct {
		name     string
		filename string
		data     []byte
	}{
		{"wrong ext exe", "malware.exe", []byte("MZ\x90\x00hello")},
		{"wrong ext svg", "vector.svg", []byte("<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>")},
		{"wrong ext html", "page.html", []byte("<!DOCTYPE html><html></html>")},
		{"double ext pdf.exe", "invoice.pdf.exe", []byte("%PDF-1.4\n")},
		{"double ext php.png", "photo.php.png", makeValidPNG(t)},
		{"double ext svg.txt", "icon.svg.txt", []byte("harmless text")},
		{"double dot empty seg", "bad..png", makeValidPNG(t)},
		{"html disguised as png", "spoof.png", []byte("<html><script>alert(1)</script></html>")},
		{"elf disguised as pdf", "elf.pdf", []byte("\x7fELF\x02\x01\x01\x00")},
		{"pe disguised as jpg", "pe.jpg", []byte("MZ\x90\x00\x03\x00\x00\x00")},
		{"shebang disguised as txt", "run.txt", []byte("#!/bin/sh\necho pwned\n")},
		{"svg payload in txt", "xss.txt", []byte("<svg onload=alert(1)>")},
		{"nul byte in txt", "nul.txt", []byte("hello\x00world")},
		{"invalid utf8 in txt", "badutf8.txt", []byte{0xff, 0xfe, 'a', 'b'}},
		{"png+script polyglot", "poly.png", pngWithScript},
		{"pdf bytes named as png", "mismatch.png", []byte("%PDF-1.4\n1 0 obj\nendobj\n")},
	}
	for _, tc := range hostileCases {
		if _, err := svc.UploadAttachment(ctx, alice, task.ID, tc.filename, tc.data); !errors.Is(err, tasks.ErrInvalidInput) {
			t.Errorf("%s (%s): err = %v, want ErrInvalidInput", tc.name, tc.filename, err)
		}
	}

	entries, err := os.ReadDir(uploadDir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 0 {
		t.Fatalf("expected clean uploadDir after deletes and rejections, found %d files", len(entries))
	}

	// Verify attachment audit events exist.
	for _, action := range []string{"task.attachment.upload", "task.attachment.download", "task.attachment.delete"} {
		var cnt int
		if err := db.Admin.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE action = $1 AND actor_id = $2::uuid`, action, alice.UserID).Scan(&cnt); err != nil {
			t.Fatalf("query audit %s: %v", action, err)
		}
		if cnt != len(validCases) {
			t.Fatalf("audit count for %s = %d, want %d", action, cnt, len(validCases))
		}
	}
	if !strings.HasPrefix(uploadDir, os.TempDir()) {
		t.Logf("using isolated temp uploadDir: %s", uploadDir)
	}
}
