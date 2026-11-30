# FLASH-T1.4: HTTP toolkit and API wiring

For the flash model (Antigravity / OpenCode), which has the repo. Spec IDs: **4.1.1** (strict input), **4.2.1/4.2.2** (generic errors, detail in logs), **4.3.1** (headers), **4.5.2** (limits, timeouts), **1.3.4** (no secrets in logs), **2.2.1** (startup/shutdown events).
Apply `serein-backend-T1.2-T1.3.zip` first (adds `internal/crypto`, `config`, `audit`, `testdb`).

Paste to the model:

```
Read AGENTS.md, docs/SPEC.md rows 4.1.1 4.2.1 4.2.2 4.3.1 4.5.2 1.3.4 2.2.1, backend/openapi.yaml (the
Error schema, the info.description rules, and /healthz), and docs/prompts/FLASH-T1.4-httpx-and-wiring.md.
Implement ONLY this task on branch task/T1.4-httpx. Do not edit internal/crypto, internal/config,
internal/audit, internal/testdb, migrations, openapi.yaml or docs. Finish with the task report from
AGENTS.md section 8, and a table: requirement -> file:function -> test name.
```

## Part 1: `backend/internal/httpx` (move and extend what is in `cmd/api/main.go`)
`cmd/api/main.go` already has the baseline (correlation id, security headers, panic recovery, path-only access log, timeouts, graceful shutdown, `/healthz`, JSON error envelope). Move it into the package, keep every existing test passing (move them too), then add:
1. `type Error struct{ Code, Message string; Status int }` and `WriteError(w, r, code Code, msg ...)` with `Code` constants for **every** code in the openapi `Error.code` enum, each mapped to the right HTTP status (`invalid_input` 400, `invalid_credentials` and `unauthenticated` 401, `forbidden`/`separation_of_duties`/`mfa_enrollment_required` 403, `not_found` 404, `conflict` 409, `payload_too_large` 413, `unsupported_media_type` 415, `too_many_attempts`/`rate_limited` 429, `internal` 500, `captcha_failed` 400, `mfa_required`/`invalid_mfa_code` 401). Optional `retry_after_seconds` field and a `Retry-After` header for 429.
2. `LimitBody(max int64) func(http.Handler) http.Handler`: wraps `http.MaxBytesReader`; default **64 KiB**; a body over the limit must produce the `payload_too_large` envelope (not Go's plain text).
3. `DecodeJSON(w, r, dst any) error` (strict): requires `Content-Type: application/json` (else `unsupported_media_type`), `DisallowUnknownFields`, exactly **one** JSON value (trailing data is `invalid_input`), empty body is `invalid_input`. All failures become the standard envelope with a **generic** message (never echo the decoder's error text or the input).
4. `ClientIP(r *http.Request) netip.Addr`: use `X-Forwarded-For` (last entry) **only** when `RemoteAddr` is a loopback or private (RFC 1918/ULA) address, otherwise use `RemoteAddr`. Reject malformed values (fall back to `RemoteAddr`). Document why (the API is reachable only through the Caddy proxy).
5. Access log: method, **path only**, status, duration, correlation id, client IP. Never log query strings, headers, or bodies. A test sends `Authorization: Bearer SECRET-TOKEN`, a `Cookie`, and `?token=SECRET-QUERY` and asserts none of those strings appear in the log output.
6. `Chain(h http.Handler, mws ...func(http.Handler) http.Handler) http.Handler`, applied in a fixed order: recover, correlation id, headers, log, body limit.
7. Keep `Strict-Transport-Security`, `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Cache-Control: no-store` on **every** response including errors and 404s.

## Part 2: wire `cmd/api/main.go`
1. Load `config.FromEnv()`. On error print the `ValidationError` text (variable names only) to stderr and exit 1 (fail closed); never print values.
2. Open a `pgxpool` from `cfg.DatabaseURL.Reveal()` (the only place the URL is revealed), `Ping` with a 5 s timeout at startup, exit 1 on failure. Close the pool on shutdown.
3. Build `audit.New(pool, cfg.Keys, logger)` and keep it in an `App` struct for later handlers. Keep `GET /healthz` returning exactly `{"status":"ok"}` and **do not add routes that are not in `openapi.yaml`**.
4. Log lifecycle as structured `system_event` lines (already present): startup (include `env`, never secrets), shutdown started/complete.
5. `ops/compose.yml` `api` service: add `environment` `SEREIN_ENV: dev`, `SEREIN_ADDR: ":8080"`, `SEREIN_DATABASE_URL: postgres://serein_app:${SEREIN_APP_PASSWORD}@postgres:5432/${POSTGRES_DB}?sslmode=disable`, `SEREIN_KEK_ACTIVE: k1`, `SEREIN_KEK_K1: ${SEREIN_KEK_K1:?run ops/dev-up.ps1}`, `SEREIN_HMAC_KEY: ${SEREIN_HMAC_KEY:?run ops/dev-up.ps1}`, and `depends_on: postgres: condition: service_healthy`.
6. `ops/dev-up.ps1` and `ops/.env.example`: generate `SEREIN_KEK_K1` and `SEREIN_HMAC_KEY` the same way the passwords are generated (fill only when empty, never print), but as **base64 of 32 random bytes** (`[Convert]::ToBase64String`). `SEREIN_JWT_KEY` will be added by a later task.

## Tests
`httpx` unit tests for every item (envelope for each code and status; body at limit and over; strict JSON cases: unknown field, two values, wrong content type, empty, 1 MiB junk, deeply nested; `ClientIP` with spoofed `X-Forwarded-For` from a public `RemoteAddr` must be ignored; header presence on 200/404/405/413/500; panic recovery leaks nothing; log redaction test above). Keep `go vet`, `gofmt -l .` clean. `go test ./...` passes without a database (integration tests skip).

## Done when (you run these and paste the output)
```powershell
cd backend ; gofmt -l . ; go vet ./... ; go test ./... -count=1
cd .. ; powershell -ExecutionPolicy Bypass -File .\ops\dev-up.ps1
docker compose -f ops/compose.yml --env-file ops/.env --profile dev ps          # api must stay Up, not restart
docker compose -f ops/compose.yml --env-file ops/.env logs api --tail 20       # shows startup system_event, no secrets
curl.exe -sS -i https://localhost:8443/healthz                                  # 200 + all security headers
curl.exe -sS -i -X POST https://localhost:8443/healthz                          # generic 404/405 envelope, headers present
```
