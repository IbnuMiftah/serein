package tasks

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"serein/backend/internal/audit"
	"serein/backend/internal/rbac"
)

const (
	MaxTitleRunes   = 200
	MaxNotesRunes   = 5000
	DefaultPageSize = 25
	MaxPageSize     = 100
)

var (
	// ErrInvalidInput is returned when task or attachment inputs fail validation.
	ErrInvalidInput = errors.New("tasks: invalid input")
	// ErrNotFound is returned when a task or attachment does not exist or is not owned by the caller.
	ErrNotFound = errors.New("tasks: not found")
	// ErrPayloadTooLarge is returned when an uploaded attachment exceeds MaxAttachmentBytes.
	ErrPayloadTooLarge = errors.New("tasks: payload too large")
)

var uuidRegex = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func isUUID(s string) bool {
	return uuidRegex.MatchString(s)
}

// DB is the subset of *pgxpool.Pool / pgx.Tx used by Service.
type DB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Clock provides injectable time for deterministic tests.
type Clock interface {
	Now() time.Time
}

// SystemClock returns current wall-clock time.
type SystemClock struct{}

func (SystemClock) Now() time.Time { return time.Now() }

// Task represents a user-owned to-do item.
type Task struct {
	ID        string
	OwnerID   string
	Title     string
	Notes     string
	DueAt     *time.Time
	Done      bool
	CreatedAt time.Time
	UpdatedAt time.Time
}

// TaskPage is a cursor-paginated slice of tasks.
type TaskPage struct {
	Items      []Task
	NextCursor *string
}

// CreateInput holds fields for creating a task.
type CreateInput struct {
	Title string
	Notes string
	DueAt *time.Time
}

// UpdateInput holds fields for partially updating a task.
type UpdateInput struct {
	Title    *string
	Notes    *string
	HasDueAt bool
	DueAt    *time.Time
	Done     *bool
}

// ListOptions controls task filtering and pagination.
type ListOptions struct {
	Filter string
	Done   *bool
	Limit  int
	Cursor string
}

// Service implements owner-scoped task CRUD and secure attachment operations.
type Service struct {
	db         DB
	aud        *audit.Logger
	clock      Clock
	storageDir string
	log        *slog.Logger
}

// NewService constructs a tasks Service with an isolated non-public attachment storage directory.
func NewService(db DB, aud *audit.Logger, clock Clock, storageDir string, log *slog.Logger) *Service {
	if clock == nil {
		clock = SystemClock{}
	}
	if log == nil {
		log = slog.Default()
	}
	if strings.TrimSpace(storageDir) == "" {
		storageDir = os.TempDir() + string(os.PathSeparator) + "serein-uploads"
	}
	return &Service{
		db:         db,
		aud:        aud,
		clock:      clock,
		storageDir: storageDir,
		log:        log,
	}
}

// Create inserts a new task owned by actor.
func (s *Service) Create(ctx context.Context, actor rbac.Subject, in CreateInput) (Task, error) {
	if !isUUID(actor.UserID) {
		return Task{}, ErrInvalidInput
	}
	title, err := validateTitle(in.Title)
	if err != nil {
		return Task{}, err
	}
	notes, err := validateNotes(in.Notes)
	if err != nil {
		return Task{}, err
	}
	var dueAt *time.Time
	if in.DueAt != nil {
		u := in.DueAt.UTC()
		dueAt = &u
	}

	var t Task
	err = s.db.QueryRow(ctx, `
		INSERT INTO tasks (owner_id, title, notes, due_at)
		VALUES ($1::uuid, $2, $3, $4)
		RETURNING id::text, owner_id::text, title, notes, due_at, done, created_at, updated_at`,
		actor.UserID, title, notes, dueAt,
	).Scan(&t.ID, &t.OwnerID, &t.Title, &t.Notes, &t.DueAt, &t.Done, &t.CreatedAt, &t.UpdatedAt)
	if err != nil {
		return Task{}, fmt.Errorf("tasks: creating task: %w", err)
	}

	s.auditBestEffort(ctx, audit.Event{
		ActorID:       actor.UserID,
		ActorName:     actorNameOrUnknown(actor.DisplayName),
		IP:            actor.IP,
		UserAgent:     actor.UserAgent,
		Action:        "task.create",
		Resource:      "task:" + t.ID,
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: actor.CorrelationID,
		Details: map[string]any{
			"task_id":    t.ID,
			"has_due_at": t.DueAt != nil,
		},
	})
	return t, nil
}

// List returns tasks strictly owned by ownerID, with filtering and keyset pagination.
func (s *Service) List(ctx context.Context, ownerID string, opts ListOptions) (TaskPage, error) {
	if !isUUID(ownerID) {
		return TaskPage{}, ErrInvalidInput
	}
	limit := opts.Limit
	if limit == 0 {
		limit = DefaultPageSize
	}
	if limit < 1 || limit > MaxPageSize {
		return TaskPage{}, ErrInvalidInput
	}

	var doneFilter *bool
	if opts.Done != nil {
		doneFilter = opts.Done
	}
	todayOnly := false
	switch opts.Filter {
	case "", "all":
	case "done":
		v := true
		if doneFilter != nil && !*doneFilter {
			return TaskPage{}, ErrInvalidInput
		}
		doneFilter = &v
	case "today":
		todayOnly = true
	default:
		return TaskPage{}, ErrInvalidInput
	}

	cursorTime, cursorID, err := parseCursor(opts.Cursor)
	if err != nil {
		return TaskPage{}, ErrInvalidInput
	}
	if cursorID == "" {
		cursorID = "00000000-0000-0000-0000-000000000000"
	}

	now := s.clock.Now().UTC()
	dayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	dayEnd := dayStart.Add(24 * time.Hour)

	rows, err := s.db.Query(ctx, `
		SELECT id::text, owner_id::text, title, notes, due_at, done, created_at, updated_at
		  FROM tasks
		 WHERE owner_id = $1::uuid
		   AND deleted_at IS NULL
		   AND ($2::boolean IS NULL OR done = $2)
		   AND ($3::boolean = false OR (due_at IS NOT NULL AND due_at >= $4::timestamptz AND due_at < $5::timestamptz))
		   AND ($6::timestamptz IS NULL OR created_at < $6::timestamptz OR (created_at = $6::timestamptz AND id < $7::uuid))
		 ORDER BY created_at DESC, id DESC
		 LIMIT $8`,
		ownerID, doneFilter, todayOnly, dayStart, dayEnd, cursorTime, cursorID, limit+1,
	)
	if err != nil {
		return TaskPage{}, fmt.Errorf("tasks: listing tasks: %w", err)
	}
	defer rows.Close()

	items := make([]Task, 0)
	for rows.Next() {
		var t Task
		if err := rows.Scan(&t.ID, &t.OwnerID, &t.Title, &t.Notes, &t.DueAt, &t.Done, &t.CreatedAt, &t.UpdatedAt); err != nil {
			return TaskPage{}, fmt.Errorf("tasks: scanning task: %w", err)
		}
		items = append(items, t)
	}
	if err := rows.Err(); err != nil {
		return TaskPage{}, fmt.Errorf("tasks: iterating tasks: %w", err)
	}

	var nextCursor *string
	if len(items) > limit {
		items = items[:limit]
		last := items[len(items)-1]
		encoded := encodeCursor(last.CreatedAt, last.ID)
		nextCursor = &encoded
	}
	return TaskPage{Items: items, NextCursor: nextCursor}, nil
}

// Get returns a single task owned by ownerID, or ErrNotFound.
func (s *Service) Get(ctx context.Context, ownerID, taskID string) (Task, error) {
	if !isUUID(ownerID) || !isUUID(taskID) {
		return Task{}, ErrNotFound
	}
	var t Task
	err := s.db.QueryRow(ctx, `
		SELECT id::text, owner_id::text, title, notes, due_at, done, created_at, updated_at
		  FROM tasks
		 WHERE id = $1::uuid
		   AND owner_id = $2::uuid
		   AND deleted_at IS NULL`,
		taskID, ownerID,
	).Scan(&t.ID, &t.OwnerID, &t.Title, &t.Notes, &t.DueAt, &t.Done, &t.CreatedAt, &t.UpdatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Task{}, ErrNotFound
		}
		return Task{}, fmt.Errorf("tasks: getting task: %w", err)
	}
	return t, nil
}

// Update applies a partial update to an owned non-deleted task, or returns ErrNotFound.
func (s *Service) Update(ctx context.Context, actor rbac.Subject, taskID string, in UpdateInput) (Task, error) {
	if !isUUID(actor.UserID) || !isUUID(taskID) {
		return Task{}, ErrNotFound
	}

	var titleVal *string
	if in.Title != nil {
		cleaned, err := validateTitle(*in.Title)
		if err != nil {
			return Task{}, err
		}
		titleVal = &cleaned
	}
	var notesVal *string
	if in.Notes != nil {
		cleaned, err := validateNotes(*in.Notes)
		if err != nil {
			return Task{}, err
		}
		notesVal = &cleaned
	}
	var dueAtVal *time.Time
	if in.HasDueAt && in.DueAt != nil {
		u := in.DueAt.UTC()
		dueAtVal = &u
	}

	var t Task
	err := s.db.QueryRow(ctx, `
		UPDATE tasks
		   SET title  = COALESCE($3, title),
		       notes  = COALESCE($4, notes),
		       due_at = CASE WHEN $5::boolean THEN $6::timestamptz ELSE due_at END,
		       done   = COALESCE($7, done)
		 WHERE id = $1::uuid
		   AND owner_id = $2::uuid
		   AND deleted_at IS NULL
		RETURNING id::text, owner_id::text, title, notes, due_at, done, created_at, updated_at`,
		taskID, actor.UserID, titleVal, notesVal, in.HasDueAt, dueAtVal, in.Done,
	).Scan(&t.ID, &t.OwnerID, &t.Title, &t.Notes, &t.DueAt, &t.Done, &t.CreatedAt, &t.UpdatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Task{}, ErrNotFound
		}
		return Task{}, fmt.Errorf("tasks: updating task: %w", err)
	}

	s.auditBestEffort(ctx, audit.Event{
		ActorID:       actor.UserID,
		ActorName:     actorNameOrUnknown(actor.DisplayName),
		IP:            actor.IP,
		UserAgent:     actor.UserAgent,
		Action:        "task.update",
		Resource:      "task:" + t.ID,
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: actor.CorrelationID,
		Details: map[string]any{
			"task_id": t.ID,
			"done":    t.Done,
		},
	})
	return t, nil
}

// Delete soft-deletes an owned non-deleted task, returning ErrNotFound if absent or not owned.
func (s *Service) Delete(ctx context.Context, actor rbac.Subject, taskID string) error {
	if !isUUID(actor.UserID) || !isUUID(taskID) {
		return ErrNotFound
	}
	now := s.clock.Now().UTC()
	var deletedID string
	err := s.db.QueryRow(ctx, `
		UPDATE tasks
		   SET deleted_at = $3::timestamptz
		 WHERE id = $1::uuid
		   AND owner_id = $2::uuid
		   AND deleted_at IS NULL
		RETURNING id::text`,
		taskID, actor.UserID, now,
	).Scan(&deletedID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return fmt.Errorf("tasks: deleting task: %w", err)
	}

	s.auditBestEffort(ctx, audit.Event{
		ActorID:       actor.UserID,
		ActorName:     actorNameOrUnknown(actor.DisplayName),
		IP:            actor.IP,
		UserAgent:     actor.UserAgent,
		Action:        "task.delete",
		Resource:      "task:" + taskID,
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: actor.CorrelationID,
		Details: map[string]any{
			"task_id": taskID,
		},
	})
	return nil
}

func validateTitle(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", ErrInvalidInput
	}
	for _, r := range raw {
		if unicode.IsControl(r) {
			return "", ErrInvalidInput
		}
	}
	cleaned := strings.TrimSpace(raw)
	n := utf8.RuneCountInString(cleaned)
	if n < 1 || n > MaxTitleRunes {
		return "", ErrInvalidInput
	}
	return cleaned, nil
}

func validateNotes(raw string) (string, error) {
	if !utf8.ValidString(raw) {
		return "", ErrInvalidInput
	}
	for _, r := range raw {
		if r == '\n' || r == '\r' || r == '\t' {
			continue
		}
		if unicode.IsControl(r) {
			return "", ErrInvalidInput
		}
	}
	if utf8.RuneCountInString(raw) > MaxNotesRunes {
		return "", ErrInvalidInput
	}
	return raw, nil
}

func parseCursor(raw string) (*time.Time, string, error) {
	if raw == "" {
		return nil, "", nil
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return nil, "", err
	}
	tsStr, idStr, ok := strings.Cut(string(decoded), "|")
	if !ok || !isUUID(idStr) {
		return nil, "", errors.New("invalid cursor")
	}
	t, err := time.Parse(time.RFC3339Nano, tsStr)
	if err != nil {
		return nil, "", err
	}
	u := t.UTC()
	return &u, idStr, nil
}

func encodeCursor(createdAt time.Time, id string) string {
	raw := createdAt.UTC().Format(time.RFC3339Nano) + "|" + id
	return base64.RawURLEncoding.EncodeToString([]byte(raw))
}

// ParseLimit parses an optional ?limit= query parameter within [1, MaxPageSize].
func ParseLimit(raw string) (int, error) {
	if raw == "" {
		return DefaultPageSize, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 || n > MaxPageSize {
		return 0, ErrInvalidInput
	}
	return n, nil
}

func actorNameOrUnknown(name string) string {
	if strings.TrimSpace(name) == "" {
		return "unknown"
	}
	return name
}

func (s *Service) auditBestEffort(ctx context.Context, ev audit.Event) {
	if s.aud == nil {
		return
	}
	if _, err := s.aud.Record(ctx, ev); err != nil {
		s.log.ErrorContext(ctx, "tasks: failed to record audit event", "action", ev.Action, "error", err.Error())
	}
}
