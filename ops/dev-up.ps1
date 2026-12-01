# Build the API on Windows (cross-compile for Linux), make sure the dev certificate exists,
# then start the dev stack.
# Usage (from the repo root):  powershell -ExecutionPolicy Bypass -File .\ops\dev-up.ps1
$ErrorActionPreference = "Stop"

# 0. Environment configuration: ops\.env (Docker Compose reads .env from the folder that holds compose.yml)
$envFile    = Join-Path $PSScriptRoot ".env"
$envExample = Join-Path $PSScriptRoot ".env.example"
$utf8NoBom  = New-Object System.Text.UTF8Encoding($false)   # a BOM can corrupt the first variable name

function New-Secret {
    $b = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($b) } finally { $rng.Dispose() }
    return ([System.BitConverter]::ToString($b) -replace '-', '').ToLowerInvariant()
}

function New-Base64Key {
    $b = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        do {
            $rng.GetBytes($b)
            $hasNonPrintable = ($b | Where-Object { $_ -lt 0x20 -or $_ -gt 0x7e } | Select-Object -First 1) -ne $null
        } while (-not $hasNonPrintable)
    } finally {
        $rng.Dispose()
    }
    return [Convert]::ToBase64String($b)
}

if (-not (Test-Path $envFile)) {
    Write-Host "ops\.env missing: creating it from .env.example..."
    [System.IO.File]::WriteAllText($envFile, [System.IO.File]::ReadAllText($envExample), $utf8NoBom)
}

# Fill every secret that is empty or absent. Existing values are never overwritten; no value is ever printed.
[string[]]$lines = [System.IO.File]::ReadAllLines($envFile)
$changed = $false
foreach ($name in @("POSTGRES_PASSWORD", "SEREIN_APP_PASSWORD")) {
    $pattern = '^' + [regex]::Escape($name) + '=(.*)$'
    $found = $false
    for ($i = 0; $i -lt $lines.Length; $i++) {
        if ($lines[$i] -match $pattern) {
            $found = $true
            if ($Matches[1].Trim() -eq "") { $lines[$i] = $name + "=" + (New-Secret); $changed = $true }
        }
    }
    if (-not $found) { $lines = $lines + ($name + "=" + (New-Secret)); $changed = $true }
}

$keyNames = @("SEREIN_KEK_K1", "SEREIN_HMAC_KEY", "SEREIN_JWT_KEY")
$usedKeys = New-Object System.Collections.Generic.HashSet[string]
foreach ($name in $keyNames) {
    $pattern = '^' + [regex]::Escape($name) + '=(.*)$'
    foreach ($line in $lines) {
        if ($line -match $pattern -and $Matches[1].Trim() -ne "") {
            [void]$usedKeys.Add($Matches[1].Trim())
        }
    }
}
foreach ($name in $keyNames) {
    $pattern = '^' + [regex]::Escape($name) + '=(.*)$'
    $found = $false
    for ($i = 0; $i -lt $lines.Length; $i++) {
        if ($lines[$i] -match $pattern) {
            $found = $true
            if ($Matches[1].Trim() -eq "") {
                do { $val = New-Base64Key } while (-not $usedKeys.Add($val))
                $lines[$i] = $name + "=" + $val
                $changed = $true
            }
        }
    }
    if (-not $found) {
        do { $val = New-Base64Key } while (-not $usedKeys.Add($val))
        $lines = $lines + ($name + "=" + $val)
        $changed = $true
    }
}

if ($changed) {
    [System.IO.File]::WriteAllLines($envFile, $lines, $utf8NoBom)
    Write-Host "ops\.env updated (generated secrets are not displayed)."
}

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
$dc = @("compose", "-f", $compose, "--env-file", $envFile)
docker @dc --profile dev up -d --build --force-recreate
if ($LASTEXITCODE -ne 0) { throw "docker compose failed (see the message above)" }
docker @dc --profile dev ps
