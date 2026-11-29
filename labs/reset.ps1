#Requires -Version 5.1
<#
.SYNOPSIS
  Reset the AI Hacker benchmark labs to a known state.

.DESCRIPTION
  Restarts the stateless Aegis Shop targets (vulnerable and fixed), which
  rebuild their deterministic in-memory seed data. Prints guidance for Juice
  Shop and crAPI, whose reset semantics differ. Safe and idempotent: it never
  deletes volumes and never stops the platform infrastructure.

.PARAMETER ComposeFile
  Optional path to the compose file. Defaults to docker-compose.dev.yml at the
  repository root.
#>
[CmdletBinding()]
param(
    [string]$ComposeFile = ""
)

$labDir = $PSScriptRoot
$repoRoot = Split-Path -Parent $labDir

if ([string]::IsNullOrWhiteSpace($ComposeFile)) {
    $ComposeFile = Join-Path -Path $repoRoot -ChildPath "docker-compose.dev.yml"
}

Write-Host "AI Hacker lab reset (safe, idempotent)"
Write-Host "Compose file: $ComposeFile"
Write-Host ""

if (-not (Test-Path -LiteralPath $ComposeFile)) {
    Write-Host "ERROR: compose file not found: $ComposeFile" -ForegroundColor Red
    exit 1
}

$dockerCommand = Get-Command docker -ErrorAction SilentlyContinue
if ($null -eq $dockerCommand) {
    Write-Host "ERROR: docker CLI not found on PATH." -ForegroundColor Red
    exit 1
}

Write-Host "Restarting stateless Aegis Shop targets (deterministic in-memory seed)..."
& docker compose -f $ComposeFile restart aegis-shop aegis-shop-fixed
$restartExitCode = $LASTEXITCODE

if ($restartExitCode -ne 0) {
    Write-Host ""
    Write-Host "Restart failed with exit code $restartExitCode." -ForegroundColor Yellow
    Write-Host "Start the lab stack first, then rerun this script:"
    Write-Host "  docker compose -f `"$ComposeFile`" up -d"
    exit $restartExitCode
}

Write-Host ""
Write-Host "Aegis Shop reset complete (lab-net internal-only via egress-proxy, ADR 009)."
Write-Host "  vulnerable: http://aegis-shop:8000        (AEGIS_FIXED=0)"
Write-Host "  fixed:      http://aegis-shop-fixed:8000  (AEGIS_FIXED=1)"
Write-Host ""
Write-Host "Juice Shop (http://juice-shop:3000)"
Write-Host "  Its SQLite state lives in the container writable layer, so a plain"
Write-Host "  restart does NOT reset it. Recreate the container from the image:"
Write-Host "    docker compose -f `"$ComposeFile`" rm -sfv juice-shop"
Write-Host "    docker compose -f `"$ComposeFile`" up -d juice-shop"
Write-Host ""
Write-Host "crAPI (http://crapi-web:80)"
Write-Host "  State lives in named Postgres and MongoDB volumes, so a restart does"
Write-Host "  NOT reset it. For a destructive crAPI-only reset, remove the crAPI"
Write-Host "  volumes (never the platform postgres_data or minio_data volumes):"
Write-Host "    docker compose -f `"$ComposeFile`" rm -sf crapi-identity crapi-workshop crapi-community crapi-web crapi-postgres crapi-mongodb"
Write-Host "    docker volume ls   # find the *_crapi_postgres_data and *_crapi_mongo_data names"
Write-Host "    docker volume rm <project>_crapi_postgres_data <project>_crapi_mongo_data"
Write-Host "    docker compose -f `"$ComposeFile`" up -d crapi-identity crapi-workshop crapi-community crapi-web"
Write-Host ""
Write-Host "Done."
exit 0
