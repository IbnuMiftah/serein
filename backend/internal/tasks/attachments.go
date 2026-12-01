package tasks

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"serein/backend/internal/audit"
	"serein/backend/internal/crypto"
	"serein/backend/internal/rbac"
)

const (
	// MaxAttachmentBytes is the maximum allowed attachment payload size (2 MiB).
	MaxAttachmentBytes int64 = 2 << 20
	maxDisplayFilename       = 120
)

// Attachment is persisted metadata for an uploaded task attachment.
type Attachment struct {
	ID          string
	TaskID      string
	OwnerID     string
	Filename    string
	ContentType string
	SizeBytes   int
	SHA256Hex   string
	CreatedAt   time.Time
	storageName string
}

// AttachmentPage is a cursor-paginated slice of attachments.
type AttachmentPage struct {
	Items      []Attachment
	NextCursor *string
}

var disallowedInnerExtensions = map[string]struct{}{
	"exe": {}, "dll": {}, "so": {}, "dylib": {}, "bin": {},
	"bat": {}, "cmd": {}, "com": {}, "msi": {}, "msp": {},
	"scr": {}, "pif": {}, "cpl": {}, "hta": {}, "vbs": {},
	"vbe": {}, "js": {}, "jse": {}, "mjs": {}, "cjs": {},
	"wsf": {}, "wsh": {}, "ps1": {}, "psm1": {}, "psd1": {},
	"sh": {}, "bash": {}, "zsh": {}, "ksh": {}, "csh": {},
	"py": {}, "pyc": {}, "rb": {}, "pl": {}, "cgi": {},
	"php": {}, "php3": {}, "php4": {}, "php5": {}, "phtml": {},
	"phar": {}, "asp": {}, "aspx": {}, "jsp": {}, "jspx": {},
	"cfm": {}, "html": {}, "htm": {}, "xhtml": {}, "svg": {},
	"xml": {}, "xsl": {}, "xslt": {}, "swf": {}, "jar": {},
	"war": {}, "ear": {}, "class": {}, "apk": {}, "ipa": {},
	"dmg": {}, "iso": {}, "img": {}, "lnk": {}, "reg": {},
	"inf": {}, "png": {}, "jpg": {}, "jpeg": {}, "gif": {},
	"webp": {}, "pdf": {}, "txt": {}, "doc": {}, "docx": {},
	"xls": {}, "xlsx": {}, "zip": {}, "tar": {}, "gz": {},
	"7z": {}, "rar": {},
}

var polyglotMarkers = [][]byte{
	[]byte("<svg"),
	[]byte("<script"),
	[]byte("<!doctype html"),
	[]byte("<html"),
	[]byte("<?php"),
	[]byte("<iframe"),
}

var textExtraMarkupMarkers = [][]byte{
	[]byte("<!doctype"),
	[]byte("<object"),
	[]byte("<embed"),
	[]byte("<?xml"),
}

var executableHeaders = [][]byte{
	[]byte("MZ"),
	[]byte("\x7fELF"),
	[]byte("PK\x03\x04"),
	{0xfe, 0xed, 0xfa, 0xce},
	{0xfe, 0xed, 0xfa, 0xcf},
	{0xcf, 0xfa, 0xed, 0xfe},
	{0xce, 0xfa, 0xed, 0xfe},
	{0xca, 0xfe, 0xba, 0xbe},
}

// ReadAttachmentLimited reads at most MaxAttachmentBytes from r, returning ErrPayloadTooLarge if exceeded.
func ReadAttachmentLimited(r io.Reader) ([]byte, error) {
	if r == nil {
		return nil, ErrInvalidInput
	}
	lr := io.LimitReader(r, MaxAttachmentBytes+1)
	data, err := io.ReadAll(lr)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return nil, ErrPayloadTooLarge
		}
		return nil, fmt.Errorf("tasks: reading upload body: %w", err)
	}
	if int64(len(data)) > MaxAttachmentBytes {
		return nil, ErrPayloadTooLarge
	}
	if len(data) == 0 {
		return nil, ErrInvalidInput
	}
	return data, nil
}

// UploadAttachment validates filename, size, extension, and sniffed magic bytes, stores the file
// under a random name inside storageDir, and inserts the owner-scoped attachment record.
func (s *Service) UploadAttachment(ctx context.Context, actor rbac.Subject, taskID, originalFilename string, data []byte) (Attachment, error) {
	if !isUUID(actor.UserID) || !isUUID(taskID) {
		return Attachment{}, ErrNotFound
	}
	if int64(len(data)) > MaxAttachmentBytes {
		return Attachment{}, ErrPayloadTooLarge
	}
	if len(data) == 0 {
		return Attachment{}, ErrInvalidInput
	}

	displayName, expectedMIME, safeExt, err := validateAttachmentFilename(originalFilename)
	if err != nil {
		return Attachment{}, err
	}
	if err := sniffAndVerifyContent(expectedMIME, data); err != nil {
		return Attachment{}, err
	}

	// Verify ownership & non-deleted task before writing to disk.
	var exists string
	err = s.db.QueryRow(ctx, `
		SELECT id::text
		  FROM tasks
		 WHERE id = $1::uuid
		   AND owner_id = $2::uuid
		   AND deleted_at IS NULL`,
		taskID, actor.UserID,
	).Scan(&exists)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Attachment{}, ErrNotFound
		}
		return Attachment{}, fmt.Errorf("tasks: checking task ownership for upload: %w", err)
	}

	tok, err := crypto.RandomToken(24)
	if err != nil {
		return Attachment{}, fmt.Errorf("tasks: generating storage filename: %w", err)
	}
	storageName := tok + safeExt

	if err := os.MkdirAll(s.storageDir, 0o700); err != nil {
		return Attachment{}, fmt.Errorf("tasks: creating upload directory: %w", err)
	}
	root, err := os.OpenRoot(s.storageDir)
	if err != nil {
		return Attachment{}, fmt.Errorf("tasks: opening upload directory: %w", err)
	}
	defer root.Close()

	f, err := root.OpenFile(storageName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return Attachment{}, fmt.Errorf("tasks: creating attachment file: %w", err)
	}
	writeErr := writeAllAndClose(f, data)
	if writeErr != nil {
		_ = root.Remove(storageName)
		return Attachment{}, fmt.Errorf("tasks: writing attachment file: %w", writeErr)
	}

	sum := sha256.Sum256(data)
	shaHex := hex.EncodeToString(sum[:])

	var att Attachment
	err = s.db.QueryRow(ctx, `
		INSERT INTO task_attachments (task_id, owner_id, original_name, storage_name, content_type, size_bytes, sha256_hex)
		VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6, $7)
		RETURNING id::text, task_id::text, owner_id::text, original_name, content_type, size_bytes, sha256_hex, created_at`,
		taskID, actor.UserID, displayName, storageName, expectedMIME, len(data), shaHex,
	).Scan(
		&att.ID, &att.TaskID, &att.OwnerID, &att.Filename, &att.ContentType,
		&att.SizeBytes, &att.SHA256Hex, &att.CreatedAt,
	)
	if err != nil {
		_ = root.Remove(storageName)
		return Attachment{}, fmt.Errorf("tasks: inserting attachment metadata: %w", err)
	}

	s.auditBestEffort(ctx, audit.Event{
		ActorID:       actor.UserID,
		ActorName:     actorNameOrUnknown(actor.DisplayName),
		IP:            actor.IP,
		UserAgent:     actor.UserAgent,
		Action:        "task.attachment.upload",
		Resource:      "task:" + taskID,
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: actor.CorrelationID,
		Details: map[string]any{
			"task_id":       taskID,
			"attachment_id": att.ID,
			"content_type":  att.ContentType,
			"size_bytes":    att.SizeBytes,
		},
	})
	return att, nil
}

// ListAttachments returns paginated attachments for a non-deleted task owned by ownerID.
func (s *Service) ListAttachments(ctx context.Context, ownerID, taskID string, limit int, cursor string) (AttachmentPage, error) {
	if !isUUID(ownerID) || !isUUID(taskID) {
		return AttachmentPage{}, ErrNotFound
	}
	if limit == 0 {
		limit = DefaultPageSize
	}
	if limit < 1 || limit > MaxPageSize {
		return AttachmentPage{}, ErrInvalidInput
	}
	cursorTime, cursorID, err := parseCursor(cursor)
	if err != nil {
		return AttachmentPage{}, ErrInvalidInput
	}
	if cursorID == "" {
		cursorID = "00000000-0000-0000-0000-000000000000"
	}

	// Ensure task exists and belongs to ownerID.
	if _, err := s.Get(ctx, ownerID, taskID); err != nil {
		return AttachmentPage{}, err
	}

	rows, err := s.db.Query(ctx, `
		SELECT a.id::text, a.task_id::text, a.owner_id::text, a.original_name,
		       a.content_type, a.size_bytes, a.sha256_hex, a.created_at
		  FROM task_attachments a
		  JOIN tasks t ON t.id = a.task_id
		 WHERE a.task_id = $1::uuid
		   AND a.owner_id = $2::uuid
		   AND t.owner_id = $2::uuid
		   AND t.deleted_at IS NULL
		   AND ($3::timestamptz IS NULL OR a.created_at < $3::timestamptz OR (a.created_at = $3::timestamptz AND a.id < $4::uuid))
		 ORDER BY a.created_at DESC, a.id DESC
		 LIMIT $5`,
		taskID, ownerID, cursorTime, cursorID, limit+1,
	)
	if err != nil {
		return AttachmentPage{}, fmt.Errorf("tasks: listing attachments: %w", err)
	}
	defer rows.Close()

	items := make([]Attachment, 0)
	for rows.Next() {
		var att Attachment
		if err := rows.Scan(
			&att.ID, &att.TaskID, &att.OwnerID, &att.Filename,
			&att.ContentType, &att.SizeBytes, &att.SHA256Hex, &att.CreatedAt,
		); err != nil {
			return AttachmentPage{}, fmt.Errorf("tasks: scanning attachment: %w", err)
		}
		items = append(items, att)
	}
	if err := rows.Err(); err != nil {
		return AttachmentPage{}, fmt.Errorf("tasks: iterating attachments: %w", err)
	}

	var nextCursor *string
	if len(items) > limit {
		items = items[:limit]
		last := items[len(items)-1]
		encoded := encodeCursor(last.CreatedAt, last.ID)
		nextCursor = &encoded
	}
	return AttachmentPage{Items: items, NextCursor: nextCursor}, nil
}

// DownloadAttachment loads validated attachment metadata and file bytes for the task owner.
func (s *Service) DownloadAttachment(ctx context.Context, actor rbac.Subject, taskID, attachmentID string) (Attachment, []byte, error) {
	if !isUUID(actor.UserID) || !isUUID(taskID) || !isUUID(attachmentID) {
		return Attachment{}, nil, ErrNotFound
	}

	var att Attachment
	err := s.db.QueryRow(ctx, `
		SELECT a.id::text, a.task_id::text, a.owner_id::text, a.original_name,
		       a.storage_name, a.content_type, a.size_bytes, a.sha256_hex, a.created_at
		  FROM task_attachments a
		  JOIN tasks t ON t.id = a.task_id
		 WHERE a.id = $1::uuid
		   AND a.task_id = $2::uuid
		   AND a.owner_id = $3::uuid
		   AND t.owner_id = $3::uuid
		   AND t.deleted_at IS NULL`,
		attachmentID, taskID, actor.UserID,
	).Scan(
		&att.ID, &att.TaskID, &att.OwnerID, &att.Filename,
		&att.storageName, &att.ContentType, &att.SizeBytes, &att.SHA256Hex, &att.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Attachment{}, nil, ErrNotFound
		}
		return Attachment{}, nil, fmt.Errorf("tasks: loading attachment metadata: %w", err)
	}

	root, err := os.OpenRoot(s.storageDir)
	if err != nil {
		return Attachment{}, nil, fmt.Errorf("tasks: opening upload directory: %w", err)
	}
	defer root.Close()

	f, err := root.Open(att.storageName)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return Attachment{}, nil, ErrNotFound
		}
		return Attachment{}, nil, fmt.Errorf("tasks: opening attachment file: %w", err)
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, MaxAttachmentBytes+1))
	if err != nil {
		return Attachment{}, nil, fmt.Errorf("tasks: reading attachment file: %w", err)
	}
	if int64(len(data)) > MaxAttachmentBytes {
		return Attachment{}, nil, ErrPayloadTooLarge
	}

	s.auditBestEffort(ctx, audit.Event{
		ActorID:       actor.UserID,
		ActorName:     actorNameOrUnknown(actor.DisplayName),
		IP:            actor.IP,
		UserAgent:     actor.UserAgent,
		Action:        "task.attachment.download",
		Resource:      "task:" + taskID,
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: actor.CorrelationID,
		Details: map[string]any{
			"task_id":       taskID,
			"attachment_id": att.ID,
			"content_type":  att.ContentType,
		},
	})
	return att, data, nil
}

// DeleteAttachment removes an attachment owned by actor from DB and disk.
func (s *Service) DeleteAttachment(ctx context.Context, actor rbac.Subject, taskID, attachmentID string) error {
	if !isUUID(actor.UserID) || !isUUID(taskID) || !isUUID(attachmentID) {
		return ErrNotFound
	}

	var storageName string
	err := s.db.QueryRow(ctx, `
		DELETE FROM task_attachments a
		 USING tasks t
		 WHERE a.id = $1::uuid
		   AND a.task_id = $2::uuid
		   AND a.owner_id = $3::uuid
		   AND t.id = a.task_id
		   AND t.owner_id = $3::uuid
		   AND t.deleted_at IS NULL
		RETURNING a.storage_name`,
		attachmentID, taskID, actor.UserID,
	).Scan(&storageName)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		return fmt.Errorf("tasks: deleting attachment: %w", err)
	}

	if root, rootErr := os.OpenRoot(s.storageDir); rootErr == nil {
		if rmErr := root.Remove(storageName); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
			s.log.WarnContext(ctx, "tasks: failed to remove deleted attachment blob", "err", rmErr.Error())
		}
		_ = root.Close()
	}

	s.auditBestEffort(ctx, audit.Event{
		ActorID:       actor.UserID,
		ActorName:     actorNameOrUnknown(actor.DisplayName),
		IP:            actor.IP,
		UserAgent:     actor.UserAgent,
		Action:        "task.attachment.delete",
		Resource:      "task:" + taskID,
		Outcome:       audit.OutcomeSuccess,
		CorrelationID: actor.CorrelationID,
		Details: map[string]any{
			"task_id":       taskID,
			"attachment_id": attachmentID,
		},
	})
	return nil
}

func validateAttachmentFilename(raw string) (displayName, expectedMIME, safeExt string, err error) {
	if !utf8.ValidString(raw) {
		return "", "", "", ErrInvalidInput
	}
	// Strip any path prefix using both Unix and Windows separators.
	base := raw
	if idx := strings.LastIndexAny(base, `/\`); idx >= 0 {
		base = base[idx+1:]
	}
	base = strings.TrimSpace(base)
	if base == "" || base == "." || base == ".." {
		return "", "", "", ErrInvalidInput
	}
	for _, r := range base {
		if unicode.IsControl(r) || r == '"' || r == '\'' || r == ';' {
			return "", "", "", ErrInvalidInput
		}
	}

	parts := strings.Split(base, ".")
	if len(parts) < 2 || strings.TrimSpace(parts[0]) == "" {
		return "", "", "", ErrInvalidInput
	}
	rawExt := strings.ToLower(parts[len(parts)-1])
	for _, seg := range parts[1 : len(parts)-1] {
		s := strings.ToLower(strings.TrimSpace(seg))
		if s == "" {
			return "", "", "", ErrInvalidInput
		}
		if _, blocked := disallowedInnerExtensions[s]; blocked {
			return "", "", "", ErrInvalidInput
		}
	}

	switch rawExt {
	case "png":
		expectedMIME = "image/png"
		safeExt = ".png"
	case "jpg", "jpeg":
		expectedMIME = "image/jpeg"
		safeExt = ".jpg"
	case "pdf":
		expectedMIME = "application/pdf"
		safeExt = ".pdf"
	case "txt":
		expectedMIME = "text/plain"
		safeExt = ".txt"
	default:
		return "", "", "", ErrInvalidInput
	}

	displayName = truncateFilenamePreserveExt(base, "."+rawExt, maxDisplayFilename)
	if filepath.Base(displayName) != displayName || displayName == "" {
		return "", "", "", ErrInvalidInput
	}
	return displayName, expectedMIME, safeExt, nil
}

func truncateFilenamePreserveExt(name, ext string, maxRunes int) string {
	if utf8.RuneCountInString(name) <= maxRunes {
		return name
	}
	extRunes := utf8.RuneCountInString(ext)
	stemLimit := maxRunes - extRunes
	if stemLimit < 1 {
		return ext
	}
	stem := strings.TrimSuffix(name, name[len(name)-len(ext):])
	runes := []rune(stem)
	if len(runes) > stemLimit {
		runes = runes[:stemLimit]
	}
	return string(runes) + ext
}

func sniffAndVerifyContent(expectedMIME string, data []byte) error {
	trimmedLeft := bytes.TrimLeft(data, " \t\r\n")
	if bytes.HasPrefix(trimmedLeft, []byte("#!")) {
		return ErrInvalidInput
	}
	for _, hdr := range executableHeaders {
		if bytes.HasPrefix(data, hdr) {
			return ErrInvalidInput
		}
	}

	sniffedRaw := http.DetectContentType(data)
	sniffedMIME, _, err := mime.ParseMediaType(sniffedRaw)
	if err != nil || sniffedMIME != expectedMIME {
		return ErrInvalidInput
	}

	lower := bytes.ToLower(data)
	for _, marker := range polyglotMarkers {
		if bytes.Contains(lower, marker) {
			return ErrInvalidInput
		}
	}

	switch expectedMIME {
	case "image/png":
		if !bytes.HasPrefix(data, []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) {
			return ErrInvalidInput
		}
	case "image/jpeg":
		if !bytes.HasPrefix(data, []byte{0xff, 0xd8, 0xff}) {
			return ErrInvalidInput
		}
	case "application/pdf":
		if !bytes.HasPrefix(data, []byte("%PDF-")) {
			return ErrInvalidInput
		}
	case "text/plain":
		if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
			return ErrInvalidInput
		}
		for _, marker := range textExtraMarkupMarkers {
			if bytes.Contains(lower, marker) {
				return ErrInvalidInput
			}
		}
	default:
		return ErrInvalidInput
	}
	return nil
}

func writeAllAndClose(f *os.File, data []byte) error {
	_, writeErr := f.Write(data)
	closeErr := f.Close()
	if writeErr != nil {
		return writeErr
	}
	return closeErr
}
