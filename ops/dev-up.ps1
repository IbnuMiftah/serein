# Build the API on Windows (cross-compile for Linux), make sure the dev certificate exists,
# then start the dev stack.
# Usage (from the repo root):  powershell -ExecutionPolicy Bypass -File .\ops\dev-up.ps1
$ErrorActionPreference = "Stop"

# 1. Dev TLS certificate (created once with mkcert; the files are git-ignored)
$tls = Join-Path $PSScriptRoot "tls"
New-Item -ItemType Directory -Force -Path $tls | Out-Null
if (-not (Test-Path (Join-Path $tls "dev.pem")) -or -not (Test-Path (Join-Path $tls "dev-key.pem"))) {
    Write-Host "Dev certificate missing: creating it with mkcert..."
    mkcert -cert-file (Join-Path $tls "dev.pem") -key-file (Join-Path $tls "dev-key.pem") localhost 127.0.0.1 ::1
    if ($LASTEXITCODE -ne 0) { throw "mkcert failed. Run 'mkcert -install' once, then retry." }
}

# 2. Build the API binary for Linux
Push-Location (Join-Path $PSScriptRoot "..\backend")
try {
    $env:GOOS = "linux"; $env:GOARCH = "amd64"; $env:CGO_ENABLED = "0"
    go build -trimpath -ldflags="-s -w" -o bin/api ./cmd/api
    if ($LASTEXITCODE -ne 0) { throw "go build failed" }
}
finally {
    Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED -ErrorAction SilentlyContinue
    Pop-Location
}

# 3. Start the stack (recreate so a crashed proxy picks up the certificate)
$compose = Join-Path $PSScriptRoot "compose.yml"
docker compose -f $compose --profile dev up -d --build --force-recreate
if ($LASTEXITCODE -ne 0) { throw "docker compose failed (see the message above)" }
docker compose -f $compose --profile dev ps
