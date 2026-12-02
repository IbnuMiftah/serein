package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"serein/backend/internal/alerts"
	"serein/backend/internal/audit"
	"serein/backend/internal/httpx"
	"serein/backend/internal/rbac"
)

const (
	defaultAuditPageLimit = 50
	maxAuditPageLimit     = 100
	auditExportBatchSize  = 200
)

type auditEventResponse struct {
	ID            int64          `json:"id"`
	TS            time.Time      `json:"ts"`
	ActorID       *string        `json:"actor_id"`
	ActorName     string         `json:"actor_name,omitempty"`
	IP            string         `json:"ip,omitempty"`
	Action        string         `json:"action"`
	Resource      string         `json:"resource,omitempty"`
	Outcome       string         `json:"outcome"`
	CorrelationID string         `json:"correlation_id,omitempty"`
	Details       map[string]any `json:"details,omitempty"`
	Hash          string         `json:"hash"`
	PrevHash      string         `json:"prev_hash"`
}

type auditEventPageResponse struct {
	Items      []auditEventResponse `json:"items"`
	NextCursor *string              `json:"next_cursor"`
}

type auditVerifyResponse struct {
	Valid          bool      `json:"valid"`
	EventsChecked  int64     `json:"events_checked"`
	FirstBrokenID  *int64    `json:"first_broken_id"`
	CheckedAt      time.Time `json:"checked_at"`
	LastCheckpoint *string   `json:"last_checkpoint"`
}

type eventHashes struct {
	hash     string
	prevHash string
}

func parseAuditListFilter(r *http.Request) (audit.Filter, int, error) {
	q := r.URL.Query()
	var f audit.Filter

	if rawFrom := q.Get("from"); rawFrom != "" {
		t, err := time.Parse(time.RFC3339, rawFrom)
		if err != nil {
			return audit.Filter{}, 0, errors.New("invalid from")
		}
		f.From = t.UTC()
	}
	if rawTo := q.Get("to"); rawTo != "" {
		t, err := time.Parse(time.RFC3339, rawTo)
		if err != nil {
			return audit.Filter{}, 0, errors.New("invalid to")
		}
		f.To = t.UTC()
	}
	if actorID := q.Get("actor_id"); actorID != "" {
		if !isUUIDString(actorID) {
			return audit.Filter{}, 0, errors.New("invalid actor_id")
		}
		f.ActorID = actorID
	}

	actionPrefix := q.Get("action")
	if actionPrefix == "" {
		actionPrefix = q.Get("action_prefix")
	}
	f.ActionPrefix = actionPrefix

	if outcome := q.Get("outcome"); outcome != "" {
		f.Outcome = audit.Outcome(outcome)
	}

	if rawCursor := q.Get("cursor"); rawCursor != "" {
		dec, err := base64.RawURLEncoding.DecodeString(rawCursor)
		if err != nil {
			return audit.Filter{}, 0, errors.New("invalid cursor")
		}
		id, err := strconv.ParseInt(string(dec), 10, 64)
		if err != nil || id < 1 {
			return audit.Filter{}, 0, errors.New("invalid cursor id")
		}
		f.Before = id
	} else if rawBefore := q.Get("before"); rawBefore != "" {
		id, err := strconv.ParseInt(rawBefore, 10, 64)
		if err != nil || id < 1 {
			return audit.Filter{}, 0, errors.New("invalid before")
		}
		f.Before = id
	}

	limit := defaultAuditPageLimit
	if rawLimit := q.Get("limit"); rawLimit != "" {
		n, err := strconv.Atoi(rawLimit)
		if err != nil || n < 1 || n > maxAuditPageLimit {
			return audit.Filter{}, 0, errors.New("invalid limit")
		}
		limit = n
	}
	f.Limit = limit + 1
	return f, limit, nil
}

func (a *App) fetchAuditHashes(ctx context.Context, events []audit.StoredEvent) (map[int64]eventHashes, error) {
	hashes := make(map[int64]eventHashes, len(events))
	if len(events) == 0 {
		return hashes, nil
	}
	ids := make([]int64, len(events))
	for i, ev := range events {
		ids[i] = ev.ID
	}

	rows, err := a.Pool.Query(ctx, `
		SELECT id, encode(prev_hash, 'hex'), encode(hash, 'hex')
		  FROM audit_events
		 WHERE id = ANY($1::bigint[])`,
		ids,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	for rows.Next() {
		var (
			id       int64
			prevHash string
			hash     string
		)
		if err := rows.Scan(&id, &prevHash, &hash); err != nil {
			return nil, err
		}
		hashes[id] = eventHashes{hash: hash, prevHash: prevHash}
	}
	return hashes, rows.Err()
}

func toAuditEventResponses(events []audit.StoredEvent, hashes map[int64]eventHashes) []auditEventResponse {
	items := make([]auditEventResponse, 0, len(events))
	for _, ev := range events {
		var actorID *string
		if ev.ActorID != "" {
			id := ev.ActorID
			actorID = &id
		}
		h := hashes[ev.ID]
		items = append(items, auditEventResponse{
			ID:            ev.ID,
			TS:            ev.Time,
			ActorID:       actorID,
			ActorName:     ev.ActorName,
			IP:            ev.IP,
			Action:        ev.Action,
			Resource:      ev.Resource,
			Outcome:       string(ev.Outcome),
			CorrelationID: ev.CorrelationID,
			Details:       ev.Details,
			Hash:          h.hash,
			PrevHash:      h.prevHash,
		})
	}
	return items
}

func (a *App) handleAuditEvents(w http.ResponseWriter, r *http.Request) {
	if _, ok := rbac.SubjectFromContext(r.Context()); !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	if a.Audit == nil || a.Pool == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	filter, limit, err := parseAuditListFilter(r)
	if err != nil {
		httpx.WriteError(w, r, httpx.CodeInvalidInput)
		return
	}

	events, err := a.Audit.List(r.Context(), filter)
	if err != nil {
		if errors.Is(err, audit.ErrInvalidEvent) {
			httpx.WriteError(w, r, httpx.CodeInvalidInput)
			return
		}
		a.logInternalError(r, "audit list failed", err)
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	var nextCursor *string
	if len(events) > limit {
		events = events[:limit]
		lastID := events[len(events)-1].ID
		enc := base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(lastID, 10)))
		nextCursor = &enc
	}

	hashes, err := a.fetchAuditHashes(r.Context(), events)
	if err != nil {
		a.logInternalError(r, "audit fetch hashes failed", err)
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	httpx.WriteJSON(w, http.StatusOK, auditEventPageResponse{
		Items:      toAuditEventResponses(events, hashes),
		NextCursor: nextCursor,
	})
}

func (a *App) handleAuditVerify(w http.ResponseWriter, r *http.Request) {
	sub, ok := rbac.SubjectFromContext(r.Context())
	if !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	if a.Audit == nil || a.Pool == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	res, err := a.Audit.Verify(r.Context())
	if err != nil {
		a.logInternalError(r, "audit verify failed", err)
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	var lastCheckpoint *string
	var cpHex string
	cpErr := a.Pool.QueryRow(r.Context(), `
		SELECT encode(last_hash, 'hex')
		  FROM audit_checkpoints
		 ORDER BY id DESC
		 LIMIT 1`,
	).Scan(&cpHex)
	if cpErr == nil && cpHex != "" {
		lastCheckpoint = &cpHex
	} else if cpErr != nil && !errors.Is(cpErr, pgx.ErrNoRows) {
		a.logInternalError(r, "audit checkpoint query failed", cpErr)
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	if !res.Valid && a.Alerts != nil {
		details := map[string]any{
			"events_checked": res.EventsChecked,
			"reason":         res.Reason,
		}
		if res.FirstBrokenID != nil {
			details["first_broken_id"] = *res.FirstBrokenID
		}
		if _, _, alertErr := a.Alerts.EvaluateAndRaise(r.Context(), alerts.Signal{
			Rule:    alerts.RuleAuditChainBroken,
			ActorID: sub.UserID,
			Subject: "audit_chain",
			Details: details,
		}); alertErr != nil && a.Log != nil {
			a.Log.ErrorContext(r.Context(), "failed to raise audit_chain_broken alert", "error", alertErr.Error())
		}
	}

	httpx.WriteJSON(w, http.StatusOK, auditVerifyResponse{
		Valid:          res.Valid,
		EventsChecked:  res.EventsChecked,
		FirstBrokenID:  res.FirstBrokenID,
		CheckedAt:      time.Now().UTC(),
		LastCheckpoint: lastCheckpoint,
	})
}

func (a *App) handleAuditExport(w http.ResponseWriter, r *http.Request) {
	if _, ok := rbac.SubjectFromContext(r.Context()); !ok {
		httpx.WriteError(w, r, httpx.CodeUnauthenticated)
		return
	}
	if a.Audit == nil || a.Pool == nil {
		httpx.WriteError(w, r, httpx.CodeInternal)
		return
	}

	filter, _, err := parseAuditListFilter(r)
	if err != nil {
		httpx.WriteError(w, r, httpx.CodeInvalidInput)
		return
	}
	filter.Limit = auditExportBatchSize

	var all []auditEventResponse
	for {
		batch, err := a.Audit.List(r.Context(), filter)
		if err != nil {
			a.logInternalError(r, "audit export list failed", err)
			httpx.WriteError(w, r, httpx.CodeInternal)
			return
		}
		if len(batch) == 0 {
			break
		}
		hashes, err := a.fetchAuditHashes(r.Context(), batch)
		if err != nil {
			a.logInternalError(r, "audit export hashes failed", err)
			httpx.WriteError(w, r, httpx.CodeInternal)
			return
		}
		all = append(all, toAuditEventResponses(batch, hashes)...)
		if len(batch) < auditExportBatchSize {
			break
		}
		filter.Before = batch[len(batch)-1].ID
	}

	w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="serein-audit-export.ndjson"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)

	enc := json.NewEncoder(w)
	for _, ev := range all {
		if err := enc.Encode(ev); err != nil {
			return
		}
	}
}
