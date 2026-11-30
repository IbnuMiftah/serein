package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"serein/backend/internal/crypto"
)

// Outcome of the audited action.
type Outcome string

const (
	OutcomeSuccess Outcome = "success"
	OutcomeDenied  Outcome = "denied"
	OutcomeFailure Outcome = "failure"
)

// detailsAAD binds sealed details to this purpose: a blob copied from another table or field will not open.
const detailsAAD = "audit.details"

var (
	actionPattern = regexp.MustCompile(`^[a-z0-9_.]{3,80}$`)
	uuidPattern   = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

// ErrInvalidEvent is returned (wrapped) for events that violate the audit contract. It is a programming error.
var ErrInvalidEvent = errors.New("audit: invalid event")

// DB is the part of pgx this package uses. *pgxpool.Pool, pgx.Tx and *pgx.Conn all satisfy it.
type DB interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Event is one auditable fact: who did what to which resource, with what outcome.
type Event struct {
	ActorID       string     // UUID text; "" for anonymous or system actors
	ActorName     string     // display name or e-mail at the time; kept even if the account is later erased
	IP            netip.Addr // zero value when unknown
	UserAgent     string
	Action        string // dotted lower-case verb, for example "auth.login.failed" (see x-audit in openapi.yaml)
	Resource      string // for example "task:3f2a..." or "user:9b1c..."
	Outcome       Outcome
	CorrelationID string
	Details       map[string]any // never put secrets here; look-alikes are redacted
}

// Logger records and reads audit events.
type Logger struct {
	db   DB
	keys *crypto.KeyRing
	log  *slog.Logger
}

// New returns a Logger. db may be a pool or a transaction.
func New(db DB, keys *crypto.KeyRing, log *slog.Logger) *Logger {
	if log == nil {
		log = slog.Default()
	}
	return &Logger{db: db, keys: keys, log: log}
}

func (e *Event) validate() error {
	switch {
	case !actionPattern.MatchString(e.Action):
		return fmt.Errorf("%w: action must match %s", ErrInvalidEvent, actionPattern)
	case e.Outcome != OutcomeSuccess && e.Outcome != OutcomeDenied && e.Outcome != OutcomeFailure:
		return fmt.Errorf("%w: outcome must be success, denied or failure", ErrInvalidEvent)
	case e.ActorID != "" && !uuidPattern.MatchString(e.ActorID):
		return fmt.Errorf("%w: actor id must be a UUID", ErrInvalidEvent)
	}
	return nil
}

// Record appends an event and returns its id. Free-text fields are sanitised and truncated, never rejected:
// an audit entry must not be lost because a user agent was long or contained a control character.
// Invalid actions or outcomes ARE rejected (they are programmer errors, not input).
func (l *Logger) Record(ctx context.Context, e Event) (int64, error) {
	if err := e.validate(); err != nil {
		return 0, err
	}
	scrubbed, hits, err := scrubDetails(e.Details)
	if err != nil {
		return 0, fmt.Errorf("%w: details are not JSON-serialisable", ErrInvalidEvent)
	}
	if len(hits) > 0 {
		// names of keys only, never values
		l.log.Warn("audit details contained secret-looking data and were redacted", "action", e.Action, "paths", hits)
	}

	var detailsEnc []byte
	var keyID *string
	if scrubbed != nil {
		plain, err := json.Marshal(scrubbed)
		if err != nil {
			return 0, fmt.Errorf("%w: details are not JSON-serialisable", ErrInvalidEvent)
		}
		if len(plain) > MaxDetailsBytes {
			return 0, fmt.Errorf("%w: details exceed %d bytes", ErrInvalidEvent, MaxDetailsBytes)
		}
		detailsEnc, err = l.keys.Seal(plain, []byte(detailsAAD))
		if err != nil {
			return 0, fmt.Errorf("audit: sealing details: %w", err)
		}
		if id, ok := crypto.KeyIDOf(detailsEnc); ok {
			keyID = &id
		}
	}

	ip := ""
	if e.IP.IsValid() {
		ip = e.IP.Unmap().String()
	}
	var id int64
	err = l.db.QueryRow(ctx, `
		INSERT INTO audit_events (actor_id, actor_name, ip, user_agent, action, resource, outcome, correlation_id, details_enc, key_id)
		VALUES (NULLIF($1::text, '')::uuid, $2, NULLIF($3::text, '')::inet, NULLIF($4::text, ''), $5, $6, $7, $8, $9, $10)
		RETURNING id`,
		e.ActorID, sanitizeText(e.ActorName, 120), ip, sanitizeText(e.UserAgent, 256), e.Action,
		sanitizeText(e.Resource, 200), string(e.Outcome), sanitizeText(e.CorrelationID, 64), detailsEnc, keyID,
	).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("audit: insert failed: %w", err)
	}
	return id, nil
}

// Verification is the result of walking the whole chain.
type Verification struct {
	Valid         bool
	EventsChecked int64
	FirstBrokenID *int64 // nil when valid, or when the head (not a specific event) is inconsistent
	Reason        string
}

// Verify walks the chain inside the database. It is O(n); give it a context deadline, and for a very large
// log run it in a transaction with SET LOCAL statement_timeout raised above the role default.
func (l *Logger) Verify(ctx context.Context) (Verification, error) {
	var v Verification
	var first *int64
	if err := l.db.QueryRow(ctx, `SELECT valid, events_checked, first_broken_id, reason FROM audit_verify()`).
		Scan(&v.Valid, &v.EventsChecked, &first, &v.Reason); err != nil {
		return Verification{}, fmt.Errorf("audit: verify failed: %w", err)
	}
	v.FirstBrokenID = first
	return v, nil
}

// Checkpoint is a snapshot of the chain head. Export it somewhere an attacker with database access cannot
// reach: comparing it later exposes even a full rewrite of the chain.
type Checkpoint struct {
	ID          int64
	TakenAt     time.Time
	LastEventID int64
	LastHashHex string
}

// TakeCheckpoint records the current head and returns it.
func (l *Logger) TakeCheckpoint(ctx context.Context) (Checkpoint, error) {
	var c Checkpoint
	if err := l.db.QueryRow(ctx, `SELECT audit_take_checkpoint()`).Scan(&c.ID); err != nil {
		return Checkpoint{}, fmt.Errorf("audit: checkpoint failed: %w", err)
	}
	if err := l.db.QueryRow(ctx, `SELECT taken_at, last_event_id, encode(last_hash, 'hex') FROM audit_checkpoints WHERE id = $1`, c.ID).
		Scan(&c.TakenAt, &c.LastEventID, &c.LastHashHex); err != nil {
		return Checkpoint{}, fmt.Errorf("audit: reading checkpoint failed: %w", err)
	}
	return c, nil
}

// StoredEvent is an event as read back, with details decrypted.
type StoredEvent struct {
	ID                int64
	Time              time.Time
	ActorID           string
	ActorName         string
	IP                string
	UserAgent         string
	Action            string
	Resource          string
	Outcome           Outcome
	CorrelationID     string
	Details           map[string]any
	DetailsUnreadable bool // the details could not be decrypted (for example the key was retired)
}

// Filter selects events. Zero fields mean "any". Results are newest first; pass the last ID of a page as
// Before to get the next page.
type Filter struct {
	Before       int64
	From, To     time.Time // From inclusive, To exclusive
	ActorID      string
	ActionPrefix string
	Outcome      Outcome
	Limit        int // 1..200, default 50
}

// List reads events and decrypts their details. The caller is responsible for authorising the read
// (only security_officer and auditor may) and for recording that the read happened.
func (l *Logger) List(ctx context.Context, f Filter) ([]StoredEvent, error) {
	if f.Limit <= 0 {
		f.Limit = 50
	}
	if f.Limit > 200 {
		f.Limit = 200
	}
	if f.ActorID != "" && !uuidPattern.MatchString(f.ActorID) {
		return nil, fmt.Errorf("%w: actor id must be a UUID", ErrInvalidEvent)
	}
	if f.Outcome != "" && f.Outcome != OutcomeSuccess && f.Outcome != OutcomeDenied && f.Outcome != OutcomeFailure {
		return nil, fmt.Errorf("%w: unknown outcome filter", ErrInvalidEvent)
	}
	var from, to any
	if !f.From.IsZero() {
		from = f.From
	}
	if !f.To.IsZero() {
		to = f.To
	}
	prefix := ""
	if f.ActionPrefix != "" {
		if !regexp.MustCompile(`^[a-z0-9_.]{1,80}$`).MatchString(f.ActionPrefix) {
			return nil, fmt.Errorf("%w: action prefix must match [a-z0-9_.]", ErrInvalidEvent)
		}
		prefix = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(f.ActionPrefix) + "%"
	}
	rows, err := l.db.Query(ctx, `
		SELECT id, ts, coalesce(actor_id::text, ''), actor_name, coalesce(host(ip), ''), coalesce(user_agent, ''),
		       action, resource, outcome, correlation_id, details_enc
		  FROM audit_events
		 WHERE ($1::bigint = 0 OR id < $1)
		   AND ($2::timestamptz IS NULL OR ts >= $2)
		   AND ($3::timestamptz IS NULL OR ts <  $3)
		   AND ($4::text = '' OR actor_id = NULLIF($4, '')::uuid)
		   AND ($5::text = '' OR action LIKE $5 ESCAPE '\')
		   AND ($6::text = '' OR outcome = $6)
		 ORDER BY id DESC
		 LIMIT $7`,
		f.Before, from, to, f.ActorID, prefix, string(f.Outcome), f.Limit)
	if err != nil {
		return nil, fmt.Errorf("audit: list failed: %w", err)
	}
	defer rows.Close()

	var out []StoredEvent
	for rows.Next() {
		var e StoredEvent
		var outcome string
		var enc []byte
		if err := rows.Scan(&e.ID, &e.Time, &e.ActorID, &e.ActorName, &e.IP, &e.UserAgent, &e.Action, &e.Resource, &outcome, &e.CorrelationID, &enc); err != nil {
			return nil, fmt.Errorf("audit: scan failed: %w", err)
		}
		e.Outcome = Outcome(outcome)
		if enc != nil {
			plain, err := l.keys.Open(enc, []byte(detailsAAD))
			if err == nil {
				err = json.Unmarshal(plain, &e.Details)
			}
			if err != nil {
				e.Details, e.DetailsUnreadable = nil, true
			}
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("audit: list failed: %w", err)
	}
	return out, nil
}
