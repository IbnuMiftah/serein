package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"time"

	"serein/backend/internal/httpx"
	"serein/backend/internal/rbac"
	"serein/backend/internal/tasks"
)

type taskResponse struct {
	ID        string     `json:"id"`
	Title     string     `json:"title"`
	Notes     string     `json:"notes"`
	DueAt     *time.Time `json:"due_at"`
	Done      bool       `json:"done"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
}

type taskPageResponse struct {
	Items      []taskResponse `json:"items"`
	NextCursor *string        `json:"next_cursor"`
}

type taskCreatePayload struct {
	Title string     `json:"title"`
	Notes string     `json:"notes"`
	DueAt *time.Time `json:"due_at"`
}

type optionalDueAt struct {
	Set   bool
	Value *time.Time
}

func (o *optionalDueAt) UnmarshalJSON(data []byte) error {
	o.Set = true
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		o.Value = nil
		return nil
	}
	var t time.Time
	if err := json.Unmarshal(data, &t); err != nil {
		return err
	}
	o.Value = &t
	return nil
}

type taskUpdatePayload struct {
	Title *string       `json:"title"`
	Notes *string       `json:"notes"`
	DueAt optionalDueAt `json:"due_at"`
	Done  *bool         `json:"done"`
}

type attachmentResponse struct {
	ID          string    `json:"id"`
	Filename    string    `json:"filename"`
	ContentType string    `json:"content_type"`
	SizeBytes   int       `json:"size_bytes"`
	CreatedAt   time.Time `json:"created_at"`
}

type attachmentPageResponse struct {
	Items      []attachmentResponse `json:"items"`
	NextCursor *string              `json:"next_cursor"`
}

func toTaskResponse(t tasks.Task) taskResponse {
	return taskResponse{
		ID:        t.ID,
		Title:     t.Title,
		Notes:     t.Notes,
		DueAt:     t.DueAt,
		Done:      t.Done,
		CreatedAt: t.CreatedAt,
		UpdatedAt: t.UpdatedAt,
	}
}

func toAttachmentResponse(a tasks.Attachment) attachmentResponse {
	return attachmentResponse{
		ID:          a.ID,
		Filename:    a.Filename,
		ContentType: a.ContentType,
		SizeBytes:   a.SizeBytes,
		CreatedAt:   a.CreatedAt,
	}
}

func (a *App) handleListTasks(w http.ResponseWriter, r *http.Request) {
	sub, ok := rbac.SubjectFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	if a.Tasks == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	limit, err := tasks.ParseLimit(r.URL.Query().Get("limit"))
	if err != nil {
		a.writeTaskError(w, r, err)
		return
	}
	var doneFilter *bool
	if rawDone := r.URL.Query().Get("done"); rawDone != "" {
		b, parseErr := strconv.ParseBool(rawDone)
		if parseErr != nil {
			httpx.WriteError(w, r, httpx.CodeInvalidInput)
			return
		}
		doneFilter = &b
	}

	page, err := a.Tasks.List(r.Context(), sub.UserID, tasks.ListOptions{
		Filter: r.URL.Query().Get("filter"),
		Done:   doneFilter,
		Limit:  limit,
		Cursor: r.URL.Query().Get("cursor"),
	})
	if err != nil {
		a.writeTaskError(w, r, err)
		return
	}

	items := make([]taskResponse, 0, len(page.Items))
	for _, t := range page.Items {
		items = append(items, toTaskResponse(t))
	}
	httpx.WriteJSON(w, http.StatusOK, taskPageResponse{
		Items:      items,
		NextCursor: page.NextCursor,
	})
}

func (a *App) handleCreateTask(w http.ResponseWriter, r *http.Request) {
	sub, ok := rbac.SubjectFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	var req taskCreatePayload
	if err := httpx.DecodeJSON(w, r, &req); err != nil {
		return
	}
	if a.Tasks == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	t, err := a.Tasks.Create(r.Context(), sub, tasks.CreateInput{
		Title: req.Title,
		Notes: req.Notes,
		DueAt: req.DueAt,
	})
	if err != nil {
		a.writeTaskError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, toTaskResponse(t))
}

func (a *App) handleGetTask(w http.ResponseWriter, r *http.Request) {
	sub, ok := rbac.SubjectFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	if a.Tasks == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	t, err := a.Tasks.Get(r.Context(), sub.UserID, r.PathValue("id"))
	if err != nil {
		a.writeTaskError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, toTaskResponse(t))
}

func (a *App) handleUpdateTask(w http.ResponseWriter, r *http.Request) {
	sub, ok := rbac.SubjectFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	var req taskUpdatePayload
	if err := httpx.DecodeJSON(w, r, &req); err != nil {
		return
	}
	if a.Tasks == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	t, err := a.Tasks.Update(r.Context(), sub, r.PathValue("id"), tasks.UpdateInput{
		Title:    req.Title,
		Notes:    req.Notes,
		HasDueAt: req.DueAt.Set,
		DueAt:    req.DueAt.Value,
		Done:     req.Done,
	})
	if err != nil {
		a.writeTaskError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusOK, toTaskResponse(t))
}

func (a *App) handleDeleteTask(w http.ResponseWriter, r *http.Request) {
	sub, ok := rbac.SubjectFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	if a.Tasks == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	if err := a.Tasks.Delete(r.Context(), sub, r.PathValue("id")); err != nil {
		a.writeTaskError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) handleListAttachments(w http.ResponseWriter, r *http.Request) {
	sub, ok := rbac.SubjectFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	if a.Tasks == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	limit, err := tasks.ParseLimit(r.URL.Query().Get("limit"))
	if err != nil {
		a.writeTaskError(w, r, err)
		return
	}
	page, err := a.Tasks.ListAttachments(r.Context(), sub.UserID, r.PathValue("id"), limit, r.URL.Query().Get("cursor"))
	if err != nil {
		a.writeTaskError(w, r, err)
		return
	}

	items := make([]attachmentResponse, 0, len(page.Items))
	for _, att := range page.Items {
		items = append(items, toAttachmentResponse(att))
	}
	httpx.WriteJSON(w, http.StatusOK, attachmentPageResponse{
		Items:      items,
		NextCursor: page.NextCursor,
	})
}

func (a *App) handleUploadAttachment(w http.ResponseWriter, r *http.Request) {
	sub, ok := rbac.SubjectFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	if a.Tasks == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	mr, err := r.MultipartReader()
	if err != nil {
		httpx.WriteError(w, r, httpx.CodeInvalidInput)
		return
	}

	var (
		sawFile  bool
		filename string
		data     []byte
	)
	for {
		part, partErr := mr.NextPart()
		if errors.Is(partErr, io.EOF) {
			break
		}
		if partErr != nil {
			var maxErr *http.MaxBytesError
			if errors.As(partErr, &maxErr) {
				httpx.WriteError(w, r, httpx.CodePayloadTooLarge)
				return
			}
			httpx.WriteError(w, r, httpx.CodeInvalidInput)
			return
		}
		if part.FormName() != "file" || sawFile {
			_ = part.Close()
			httpx.WriteError(w, r, httpx.CodeInvalidInput)
			return
		}
		sawFile = true
		filename = part.FileName()
		data, err = tasks.ReadAttachmentLimited(part)
		_ = part.Close()
		if err != nil {
			a.writeTaskError(w, r, err)
			return
		}
	}
	if !sawFile {
		httpx.WriteError(w, r, httpx.CodeInvalidInput)
		return
	}

	att, err := a.Tasks.UploadAttachment(r.Context(), sub, r.PathValue("id"), filename, data)
	if err != nil {
		a.writeTaskError(w, r, err)
		return
	}
	httpx.WriteJSON(w, http.StatusCreated, toAttachmentResponse(att))
}

func (a *App) handleDownloadAttachment(w http.ResponseWriter, r *http.Request) {
	sub, ok := rbac.SubjectFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	if a.Tasks == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	att, data, err := a.Tasks.DownloadAttachment(r.Context(), sub, r.PathValue("id"), r.PathValue("attachment_id"))
	if err != nil {
		a.writeTaskError(w, r, err)
		return
	}

	disp := mime.FormatMediaType("attachment", map[string]string{"filename": att.Filename})
	if disp == "" {
		disp = "attachment"
	}
	w.Header().Set("Content-Type", att.ContentType)
	w.Header().Set("Content-Disposition", disp)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (a *App) handleDeleteAttachment(w http.ResponseWriter, r *http.Request) {
	sub, ok := rbac.SubjectFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	if a.Tasks == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	if err := a.Tasks.DeleteAttachment(r.Context(), sub, r.PathValue("id"), r.PathValue("attachment_id")); err != nil {
		a.writeTaskError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) writeTaskError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, tasks.ErrNotFound):
		httpx.WriteError(w, r, httpx.CodeNotFound)
	case errors.Is(err, tasks.ErrPayloadTooLarge):
		httpx.WriteError(w, r, httpx.CodePayloadTooLarge)
	case errors.Is(err, tasks.ErrInvalidInput):
		httpx.WriteError(w, r, httpx.CodeInvalidInput)
	default:
		if a.Log != nil {
			a.Log.ErrorContext(r.Context(), "task handler failed",
				"correlation_id", httpx.CorrelationID(r.Context()),
				"error", err.Error(),
			)
		}
		httpx.WriteError(w, r, httpx.CodeInternal)
	}
}
