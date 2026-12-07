#!/usr/bin/env pwsh
<#
.SYNOPSIS
  One-command local demo launcher for the Passkey + Password Policy Compiler stack.
  Builds container images, initializes a gitignored .env.local with random secrets if
  missing (for clean clones), starts docker-compose.local.yml, waits for 4/4 healthy,
  and prints the workspace URLs.
#>
[CmdletBinding()]
param(
  [int]$HealthTimeoutSeconds = 180,
  [switch]$NoBuild
)

$ErrorActionPreference = 'Stop'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$ComposeFile = Join-Path $RepoRoot 'docker-compose.local.yml'
$EnvLocalPath = Join-Path $RepoRoot '.env.local'

function New-RandomHex {
  param([int]$ByteCount = 32)
  $bytes = New-Object byte[] $ByteCount
  $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  try {
    $rng.GetBytes($bytes)
  } finally {
    $rng.Dispose()
  }
  return ([System.BitConverter]::ToString($bytes) -replace '-', '').ToLowerInvariant()
}

if (-not (Test-Path $ComposeFile)) {
  throw "Missing compose file at $ComposeFile"
}

if (-not (Test-Path $EnvLocalPath)) {
  Write-Host '[demo] .env.local not found; generating random non-committed local secrets...'
  $pgPass = New-RandomHex -ByteCount 24
  $recoveryPepper = New-RandomHex -ByteCount 32
  $auditKey = New-RandomHex -ByteCount 32
  $artifactSecret = New-RandomHex -ByteCount 32

  $envContent = @(
    '# Auto-generated local environment configuration for scripts/demo.ps1 (gitignored)',
    'AUTH_ORIGIN=https://app.localtest.me',
    'AUTH_ALLOWED_ORIGINS=https://app.localtest.me',
    'AUTH_RP_ID=app.localtest.me',
    'AUTH_RP_NAME=Keyguard Passkey',
    '',
    'POSTGRES_USER=passkey_auth',
    "POSTGRES_PASSWORD=$pgPass",
    'POSTGRES_DB=passkey_auth',
    "DATABASE_URL=postgresql://passkey_auth:${pgPass}@postgres:5432/passkey_auth",
    '',
    "RECOVERY_PEPPER=$recoveryPepper",
    "AUDIT_HASH_KEY=$auditKey",
    "ARTIFACT_SIGNING_SECRET=$artifactSecret",
    '',
    'TRUSTED_PROXY_COUNT=1',
    'SESSION_IDLE_TTL_SECONDS=900',
    'SESSION_ABSOLUTE_TTL_SECONDS=28800',
    'RECENT_PASSKEY_MAX_AGE_SECONDS=300'
  ) -join "`n"

  [System.IO.File]::WriteAllText($EnvLocalPath, "$envContent`n", [System.Text.UTF8Encoding]::new($false))
}

Push-Location $RepoRoot
try {
  if (-not $NoBuild) {
    Write-Host '[demo] Building passkey-auth:latest image...'
    docker build -t passkey-auth:latest ./apps/passkey-auth
    if ($LASTEXITCODE -ne 0) { throw 'Failed to build passkey-auth:latest image.' }

    Write-Host '[demo] Building passkey-compiler-workspace:latest image...'
    docker build -f apps/compiler-workspace/Dockerfile -t passkey-compiler-workspace:latest .
    if ($LASTEXITCODE -ne 0) { throw 'Failed to build passkey-compiler-workspace:latest image.' }
  }

  Write-Host '[demo] Starting Docker Compose stack...'
  docker compose -f docker-compose.local.yml --env-file .env.local up -d
  if ($LASTEXITCODE -ne 0) { throw 'docker compose up failed.' }

  $expectedContainers = @(
    'ppc-local-postgres',
    'ppc-local-passkey-auth',
    'ppc-local-compiler-workspace',
    'ppc-local-caddy'
  )

  $deadline = (Get-Date).AddSeconds($HealthTimeoutSeconds)
  $allHealthy = $false

  while ((Get-Date) -lt $deadline) {
    $healthyCount = 0
    $summary = @()
    foreach ($name in $expectedContainers) {
      $status = (docker inspect --format '{{.State.Health.Status}}' $name 2>$null)
      if ($LASTEXITCODE -ne 0 -or [string]::IsNullOrWhiteSpace($status)) {
        $status = 'starting'
      } else {
        $status = $status.Trim()
      }
      if ($status -eq 'healthy') {
        $healthyCount += 1
      } elseif ($status -eq 'unhealthy') {
        throw "Container $name reported unhealthy."
      }
      $summary += "${name}=${status}"
    }

    if ($healthyCount -eq $expectedContainers.Count) {
      $allHealthy = $true
      break
    }

    Write-Host "[demo] Waiting for health ($healthyCount/4): $($summary -join ', ')"
    Start-Sleep -Seconds 3
  }

  if (-not $allHealthy) {
    throw "Timed out after ${HealthTimeoutSeconds}s waiting for all 4 services to become healthy."
  }

  Write-Host '[demo] Stack ready (4/4 healthy).'
  Write-Host '[demo] Passkey Sign-In / Registration : https://app.localtest.me/register'
  Write-Host '[demo] Compiler Studio Workspace      : https://app.localtest.me/compiler'
} finally {
  Pop-Location
}
