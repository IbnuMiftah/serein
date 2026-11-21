# Serein

Serein is a security-focused task manager: a native **Kotlin / Jetpack Compose (Material 3)** Android client and a **Go + PostgreSQL** API. It demonstrates a complete application security programme: role-based access control with two-person separation of duties, tamper-evident hash-chained audit logging, token theft detection, and verified backup/restore.

## Architecture

- **Android Client (`android/`):** Jetpack Compose, Material 3, clean architecture (Compose UI → ViewModel → Repository → OkHttp/Retrofit).
- **Backend API (`backend/`):** Go with standard library routing, pgx for PostgreSQL, structured slog JSON logging, standard `{code, message, correlation_id}` error envelopes.
- **TLS Reverse Proxy (`ops/`):** Caddy terminates TLS for local development with `mkcert` certificates (`https://localhost:8443`). No cleartext traffic permitted.
- **Auxiliary Services (`ops/`):** PostgreSQL 18 and Mailpit (local SMTP catcher for verification and notifications).

## Quick Start (Dev Stack)

Make sure **Docker Desktop** is running. Then, from the repository root:

```powershell
powershell -ExecutionPolicy Bypass -File .\ops\dev-up.ps1
```

This script:
1. Generates `.env` from `.env.example` with a strong cryptographic password (if not already present).
2. Generates local development TLS certificates in `ops/tls/` via `mkcert` (if not already present).
3. Builds the Go backend binary for Linux.
4. Starts `api`, `caddy`, `postgres`, and `mailpit` services under the `dev` profile.

### Service Endpoints

- **API over TLS:** `https://localhost:8443` (Health check: `GET https://localhost:8443/healthz`)
- **Mailpit Web UI:** `http://localhost:8025`
- **PostgreSQL:** `127.0.0.1:5432` (bound strictly to loopback)

## Running Tests

### Backend (Go)
```powershell
cd backend
go build ./...
go test ./... -count=1
go vet ./...
cd ..
```

### Android Client
```powershell
cd android
.\gradlew assembleDebug testDebugUnitTest
cd ..
```

## Documentation

All project documentation lives in the `docs/` directory:
- [`docs/SPEC.md`](docs/SPEC.md): Full security specification and requirement traceability matrix.
- [`docs/DESIGN.md`](docs/DESIGN.md): Design system tokens, color schemes, typography, and component specifications.
- [`docs/PLAN.md`](docs/PLAN.md): Implementation plan and vertical slices.
- [`docs/PRODUCT.md`](docs/PRODUCT.md): Product scope, principles, and audience.
- [`backend/openapi.yaml`](backend/openapi.yaml): API contract.

