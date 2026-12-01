package main

import (
	"bytes"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"serein/backend/internal/auth"
	"serein/backend/internal/httpx"
	"serein/backend/internal/rbac"
	"serein/backend/internal/tasks"
	"serein/backend/internal/testdb"
)

func newTaskHTTPTestApp(t *testing.T, db *testdb.Env, clk *fakeClock) (*App, http.Handler, *auth.PasswordHasher, string) {
	t.Helper()
	app, _, pwHasher := newHTTPTestApp(t, db, clk)
	uploadDir := t.TempDir()
	app.Tasks = tasks.NewService(db.App, app.Audit, clk, uploadDir, app.Log)
	return app, app.routes(), pwHasher, uploadDir
}

func makeHTTPValidPNG(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 8, 8))
	img.Set(1, 1, color.RGBA{R: 10, G: 120, B: 200, A: 255})
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatalf("png.Encode: %v", err)
	}
	return buf.Bytes()
}

func doMultipartUpload(t *testing.T, handler http.Handler, path, bearer, fieldName, filename string, data []byte) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	fw, err := mw.CreateFormFile(fieldName, filename)
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	if _, err := fw.Write(data); err != nil {
		t.Fatalf("fw.Write: %v", err)
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("mw.Close: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, path, &body)
	req.RemoteAddr = "127.0.0.1:43210"
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestTasksHTTPCRUDPaginationAndIDOR(t *testing.T) {
	db := testdb.New(t)
	clk := newFakeClock(time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC))
	app, handler, pwHasher, _ := newTaskHTTPTestApp(t, db, clk)
	_ = app

	const samplePass = "test-passphrase-tasks-http"
	_ = seedActiveUser(t, db, pwHasher, "task-alice@example.com", "Alice", samplePass, rbac.RoleMember)
	_ = seedActiveUser(t, db, pwHasher, "task-bob@example.com", "Bob", samplePass, rbac.RoleMember)
	_ = seedActiveUser(t, db, pwHasher, "task-admin@example.com", "Admin Officer", samplePass, rbac.RoleMember, rbac.RoleAdmin, rbac.RoleSecurityOfficer)

	aliceTok := mustLoginHTTP(t, handler, "task-alice@example.com", samplePass, "198.51.100.60")
	bobTok := mustLoginHTTP(t, handler, "task-bob@example.com", samplePass, "198.51.100.61")
	adminTok := mustLoginHTTP(t, handler, "task-admin@example.com", samplePass, "198.51.100.62")

	// Unauthenticated request denied.
	assertErrorCode(t, doJSONReq(t, handler, http.MethodGet, "/v1/tasks", "", nil, nil), http.StatusUnauthorized, httpx.CodeUnauthenticated)

	// Validation: reject control char in title -> 400 invalid_input.
	assertErrorCode(t, doJSONReq(t, handler, http.MethodPost, "/v1/tasks", aliceTok.AccessToken, taskCreatePayload{
		Title: "Bad\x00Title",
	}, nil), http.StatusBadRequest, httpx.CodeInvalidInput)

	// Create 3 tasks for Alice with distinct timestamps so pagination order is deterministic.
	dueToday := time.Date(2026, 12, 2, 18, 0, 0, 0, time.UTC)
	var createdIDs []string
	for i, spec := range []taskCreatePayload{
		{Title: "Task 1", Notes: "First note", DueAt: &dueToday},
		{Title: "Task 2", Notes: "Second note"},
		{Title: "Task 3", Notes: "Third note"},
	} {
		if i > 0 {
			clk.Advance(time.Second)
		}
		rec := doJSONReq(t, handler, http.MethodPost, "/v1/tasks", aliceTok.AccessToken, spec, nil)
		if rec.Code != http.StatusCreated {
			t.Fatalf("POST /v1/tasks %d status = %d, body = %s", i, rec.Code, rec.Body.String())
		}
		var tr taskResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &tr); err != nil {
			t.Fatalf("decode task: %v", err)
		}
		createdIDs = append(createdIDs, tr.ID)
	}

	// List page 1 (limit=2) + page 2 via cursor.
	recPage1 := doJSONReq(t, handler, http.MethodGet, "/v1/tasks?limit=2", aliceTok.AccessToken, nil, nil)
	if recPage1.Code != http.StatusOK {
		t.Fatalf("GET /v1/tasks page1 status = %d, body = %s", recPage1.Code, recPage1.Body.String())
	}
	var page1 taskPageResponse
	if err := json.Unmarshal(recPage1.Body.Bytes(), &page1); err != nil {
		t.Fatalf("decode page1: %v", err)
	}
	if len(page1.Items) != 2 || page1.NextCursor == nil {
		t.Fatalf("unexpected page1: %+v", page1)
	}

	recPage2 := doJSONReq(t, handler, http.MethodGet, "/v1/tasks?limit=2&cursor="+*page1.NextCursor, aliceTok.AccessToken, nil, nil)
	if recPage2.Code != http.StatusOK {
		t.Fatalf("GET /v1/tasks page2 status = %d", recPage2.Code)
	}
	var page2 taskPageResponse
	if err := json.Unmarshal(recPage2.Body.Bytes(), &page2); err != nil {
		t.Fatalf("decode page2: %v", err)
	}
	if len(page2.Items) != 1 || page2.NextCursor != nil {
		t.Fatalf("unexpected page2: %+v", page2)
	}

	// Filter today.
	recToday := doJSONReq(t, handler, http.MethodGet, "/v1/tasks?filter=today", aliceTok.AccessToken, nil, nil)
	if recToday.Code != http.StatusOK {
		t.Fatalf("GET /v1/tasks?filter=today status = %d", recToday.Code)
	}
	var todayPage taskPageResponse
	if err := json.Unmarshal(recToday.Body.Bytes(), &todayPage); err != nil {
		t.Fatalf("decode todayPage: %v", err)
	}
	if len(todayPage.Items) != 1 || todayPage.Items[0].ID != createdIDs[0] {
		t.Fatalf("unexpected today filter result: %+v", todayPage)
	}

	// Upload a valid attachment on Task 1 before testing IDOR on attachments too.
	pngBytes := makeHTTPValidPNG(t)
	recAtt := doMultipartUpload(t, handler, "/v1/tasks/"+createdIDs[0]+"/attachments", aliceTok.AccessToken, "file", "evidence.png", pngBytes)
	if recAtt.Code != http.StatusCreated {
		t.Fatalf("upload attachment status = %d, body = %s", recAtt.Code, recAtt.Body.String())
	}
	var att attachmentResponse
	if err := json.Unmarshal(recAtt.Body.Bytes(), &att); err != nil {
		t.Fatalf("decode attachment: %v", err)
	}

	// IDOR: BOTH Bob (member) AND Admin (admin + security_officer) must get 404 on every Alice task/attachment route.
	for _, caller := range []struct {
		name string
		tok  string
	}{
		{"member_bob", bobTok.AccessToken},
		{"privileged_admin_so", adminTok.AccessToken},
	} {
		assertErrorCode(t, doJSONReq(t, handler, http.MethodGet, "/v1/tasks/"+createdIDs[0], caller.tok, nil, nil), http.StatusNotFound, httpx.CodeNotFound)
		assertErrorCode(t, doJSONReq(t, handler, http.MethodPatch, "/v1/tasks/"+createdIDs[0], caller.tok, map[string]any{"done": true}, nil), http.StatusNotFound, httpx.CodeNotFound)
		assertErrorCode(t, doJSONReq(t, handler, http.MethodDelete, "/v1/tasks/"+createdIDs[0], caller.tok, nil, nil), http.StatusNotFound, httpx.CodeNotFound)
		assertErrorCode(t, doJSONReq(t, handler, http.MethodGet, "/v1/tasks/"+createdIDs[0]+"/attachments", caller.tok, nil, nil), http.StatusNotFound, httpx.CodeNotFound)
		assertErrorCode(t, doMultipartUpload(t, handler, "/v1/tasks/"+createdIDs[0]+"/attachments", caller.tok, "file", "hijack.png", pngBytes), http.StatusNotFound, httpx.CodeNotFound)
		assertErrorCode(t, doJSONReq(t, handler, http.MethodGet, "/v1/tasks/"+createdIDs[0]+"/attachments/"+att.ID, caller.tok, nil, nil), http.StatusNotFound, httpx.CodeNotFound)
		assertErrorCode(t, doJSONReq(t, handler, http.MethodDelete, "/v1/tasks/"+createdIDs[0]+"/attachments/"+att.ID, caller.tok, nil, nil), http.StatusNotFound, httpx.CodeNotFound)
		_ = caller.name
	}

	// Owner PATCH updates title, done, and clears due_at with null.
	recPatch := doJSONReq(t, handler, http.MethodPatch, "/v1/tasks/"+createdIDs[0], aliceTok.AccessToken, map[string]any{
		"title":  "Task 1 Updated",
		"done":   true,
		"due_at": nil,
	}, nil)
	if recPatch.Code != http.StatusOK {
		t.Fatalf("PATCH /v1/tasks status = %d, body = %s", recPatch.Code, recPatch.Body.String())
	}
	var updated taskResponse
	if err := json.Unmarshal(recPatch.Body.Bytes(), &updated); err != nil {
		t.Fatalf("decode updated: %v", err)
	}
	if updated.Title != "Task 1 Updated" || !updated.Done || updated.DueAt != nil {
		t.Fatalf("unexpected patched task: %+v", updated)
	}

	// Filter done=true shows only updated Task 1.
	recDone := doJSONReq(t, handler, http.MethodGet, "/v1/tasks?done=true", aliceTok.AccessToken, nil, nil)
	if recDone.Code != http.StatusOK {
		t.Fatalf("GET /v1/tasks?done=true status = %d", recDone.Code)
	}
	var donePage taskPageResponse
	if err := json.Unmarshal(recDone.Body.Bytes(), &donePage); err != nil {
		t.Fatalf("decode donePage: %v", err)
	}
	if len(donePage.Items) != 1 || donePage.Items[0].ID != createdIDs[0] {
		t.Fatalf("unexpected done filter: %+v", donePage)
	}

	// Owner soft-deletes Task 1 -> 204, subsequent GET and attachment access return 404.
	recDel := doJSONReq(t, handler, http.MethodDelete, "/v1/tasks/"+createdIDs[0], aliceTok.AccessToken, nil, nil)
	if recDel.Code != http.StatusNoContent {
		t.Fatalf("DELETE /v1/tasks status = %d", recDel.Code)
	}
	assertErrorCode(t, doJSONReq(t, handler, http.MethodGet, "/v1/tasks/"+createdIDs[0], aliceTok.AccessToken, nil, nil), http.StatusNotFound, httpx.CodeNotFound)
	assertErrorCode(t, doJSONReq(t, handler, http.MethodGet, "/v1/tasks/"+createdIDs[0]+"/attachments/"+att.ID, aliceTok.AccessToken, nil, nil), http.StatusNotFound, httpx.CodeNotFound)
}

func TestTaskAttachmentsHTTPAllowListAndHostileUploads(t *testing.T) {
	db := testdb.New(t)
	clk := newFakeClock(time.Date(2026, 12, 2, 11, 0, 0, 0, time.UTC))
	_, handler, pwHasher, _ := newTaskHTTPTestApp(t, db, clk)

	const samplePass = "test-passphrase-attachments-http"
	_ = seedActiveUser(t, db, pwHasher, "att-owner@example.com", "Owner", samplePass, rbac.RoleMember)
	ownerTok := mustLoginHTTP(t, handler, "att-owner@example.com", samplePass, "198.51.100.70")

	recTask := doJSONReq(t, handler, http.MethodPost, "/v1/tasks", ownerTok.AccessToken, taskCreatePayload{
		Title: "Upload host checks",
	}, nil)
	if recTask.Code != http.StatusCreated {
		t.Fatalf("create task status = %d", recTask.Code)
	}
	var task taskResponse
	if err := json.Unmarshal(recTask.Body.Bytes(), &task); err != nil {
		t.Fatalf("decode task: %v", err)
	}

	// Valid TXT upload (> 64 KiB JSON limit, ~128 KiB, <= 2 MiB) proves upload route allows up to 2 MiB.
	largeTxt := bytes.Repeat([]byte("safe-log-line-0123456789abcdef\n"), 4096)
	recBigOK := doMultipartUpload(t, handler, "/v1/tasks/"+task.ID+"/attachments", ownerTok.AccessToken, "file", "large.txt", largeTxt)
	if recBigOK.Code != http.StatusCreated {
		t.Fatalf("valid 128 KiB txt upload status = %d, body = %s", recBigOK.Code, recBigOK.Body.String())
	}
	var bigAtt attachmentResponse
	if err := json.Unmarshal(recBigOK.Body.Bytes(), &bigAtt); err != nil {
		t.Fatalf("decode bigAtt: %v", err)
	}

	// Valid PNG upload & download headers verification.
	pngData := makeHTTPValidPNG(t)
	recPNG := doMultipartUpload(t, handler, "/v1/tasks/"+task.ID+"/attachments", ownerTok.AccessToken, "file", "shot.png", pngData)
	if recPNG.Code != http.StatusCreated {
		t.Fatalf("PNG upload status = %d, body = %s", recPNG.Code, recPNG.Body.String())
	}
	var pngAtt attachmentResponse
	if err := json.Unmarshal(recPNG.Body.Bytes(), &pngAtt); err != nil {
		t.Fatalf("decode pngAtt: %v", err)
	}

	recDL := doJSONReq(t, handler, http.MethodGet, "/v1/tasks/"+task.ID+"/attachments/"+pngAtt.ID, ownerTok.AccessToken, nil, nil)
	if recDL.Code != http.StatusOK {
		t.Fatalf("download status = %d, body = %s", recDL.Code, recDL.Body.String())
	}
	if !bytes.Equal(recDL.Body.Bytes(), pngData) {
		t.Fatal("downloaded PNG bytes do not match uploaded bytes")
	}
	if gotCT := recDL.Header().Get("Content-Type"); gotCT != "image/png" {
		t.Fatalf("Content-Type = %q, want image/png", gotCT)
	}
	if gotCD := recDL.Header().Get("Content-Disposition"); !strings.HasPrefix(gotCD, "attachment") {
		t.Fatalf("Content-Disposition = %q, want attachment; ...", gotCD)
	}
	if gotNoSniff := recDL.Header().Get("X-Content-Type-Options"); gotNoSniff != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", gotNoSniff)
	}

	// List attachments shows both uploads.
	recList := doJSONReq(t, handler, http.MethodGet, "/v1/tasks/"+task.ID+"/attachments", ownerTok.AccessToken, nil, nil)
	if recList.Code != http.StatusOK {
		t.Fatalf("list attachments status = %d", recList.Code)
	}
	var attPage attachmentPageResponse
	if err := json.Unmarshal(recList.Body.Bytes(), &attPage); err != nil {
		t.Fatalf("decode attPage: %v", err)
	}
	if len(attPage.Items) != 2 {
		t.Fatalf("list attachments len = %d, want 2", len(attPage.Items))
	}

	// Delete attachment -> 204, subsequent download -> 404.
	recDelAtt := doJSONReq(t, handler, http.MethodDelete, "/v1/tasks/"+task.ID+"/attachments/"+bigAtt.ID, ownerTok.AccessToken, nil, nil)
	if recDelAtt.Code != http.StatusNoContent {
		t.Fatalf("delete attachment status = %d", recDelAtt.Code)
	}
	assertErrorCode(t, doJSONReq(t, handler, http.MethodGet, "/v1/tasks/"+task.ID+"/attachments/"+bigAtt.ID, ownerTok.AccessToken, nil, nil), http.StatusNotFound, httpx.CodeNotFound)

	// Oversized (> 2 MiB) -> 413 payload_too_large.
	over := make([]byte, tasks.MaxAttachmentBytes+1)
	copy(over, []byte("%PDF-1.4\n"))
	assertErrorCode(t, doMultipartUpload(t, handler, "/v1/tasks/"+task.ID+"/attachments", ownerTok.AccessToken, "file", "huge.pdf", over), http.StatusRequestEntityTooLarge, httpx.CodePayloadTooLarge)

	// Hostile upload matrix -> 400 invalid_input.
	hostile := []struct {
		name     string
		filename string
		data     []byte
	}{
		{"exe", "payload.exe", []byte("MZ\x90\x00hello")},
		{"svg", "vector.svg", []byte("<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>")},
		{"html", "index.html", []byte("<!DOCTYPE html><html></html>")},
		{"double_ext_php_png", "photo.php.png", pngData},
		{"double_ext_pdf_exe", "invoice.pdf.exe", []byte("%PDF-1.4\n")},
		{"html_as_png", "fake.png", []byte("<html><script>alert(1)</script></html>")},
		{"elf_as_pdf", "fake.pdf", []byte("\x7fELF\x02\x01\x01\x00")},
	}
	for _, tc := range hostile {
		rec := doMultipartUpload(t, handler, "/v1/tasks/"+task.ID+"/attachments", ownerTok.AccessToken, "file", tc.filename, tc.data)
		assertErrorCode(t, rec, http.StatusBadRequest, httpx.CodeInvalidInput)
	}
}
