<#
  dev-verify.ps1 - one entry point for the lock/install/test loop.

  Captures the FULL console session (every stream, untruncated) to
  run-logs/verify-latest.log so the whole run can be read back afterwards
  off disk - you never copy-paste terminal output again.

  Usage (from anywhere; paths are resolved from the script location):

    powershell -ExecutionPolicy Bypass -File scripts\dev-verify.ps1 -Mode all
    powershell -ExecutionPolicy Bypass -File scripts\dev-verify.ps1 -Mode test
    powershell -ExecutionPolicy Bypass -File scripts\dev-verify.ps1 -Mode lock
    powershell -ExecutionPolicy Bypass -File scripts\dev-verify.ps1 -Mode docker

  Modes:
    lock    - regenerate backend/requirements*.txt (scripts/lock-deps.ps1)
    install - hash-verified install into the venv (uses `python -m pip`)
    test    - run pytest (compact: -q --tb=short, no coverage gate)
    all     - lock + install + test (the normal loop)
    cov     - full pytest WITH the 70% coverage gate
    docker  - docker build the backend prod image (matches production)

  -Venv defaults to .venv313 at the repo root.
#>
[CmdletBinding()]
param(
    [ValidateSet('lock','install','test','all','cov','docker')]
    [string]$Mode = 'all',
    [string]$Venv = '.venv313',
    [string]$PytestArgs = ''
)

$RepoRoot = Split-Path -Parent $PSScriptRoot
$Backend  = Join-Path $RepoRoot 'backend'
$LogDir   = Join-Path $RepoRoot 'run-logs'
$Log      = Join-Path $LogDir   'verify-latest.log'
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null

if (-not [System.IO.Path]::IsPathRooted($Venv)) { $Venv = Join-Path $RepoRoot $Venv }
$VenvPy = Join-Path $Venv 'Scripts\python.exe'

# Transcript records the whole session (native stdout+stderr included).
try { Stop-Transcript | Out-Null } catch {}
Start-Transcript -Path $Log -Force | Out-Null
$overall = 0

function Step([string]$name, [scriptblock]$body) {
    Write-Host ""
    Write-Host "==================== STEP: $name ====================" -ForegroundColor Cyan
    $global:LASTEXITCODE = 0
    & $body 2>&1 | Out-Host
    $code = $LASTEXITCODE
    if ($code -ne 0) {
        Write-Host "---- STEP FAILED: $name (exit $code) ----" -ForegroundColor Red
        $script:overall = 1
    } else {
        Write-Host "---- STEP OK: $name ----" -ForegroundColor Green
    }
    return $code
}

Write-Host "Mode=$Mode  Venv=$Venv  RepoRoot=$RepoRoot"
Write-Host ("Timestamp: " + (Get-Date -Format o))

if ($Mode -in @('lock','all')) {
    Step 'lock-deps' { & powershell -ExecutionPolicy Bypass -File (Join-Path $RepoRoot 'scripts\lock-deps.ps1') } | Out-Null
}

if ($Mode -in @('install','all','cov')) {
    if (-not (Test-Path $VenvPy)) {
        Write-Host "venv python not found at $VenvPy - create it with: py -3.13 -m venv $Venv" -ForegroundColor Red
        $overall = 1
    } else {
        Push-Location $Backend
        # `python -m pip` (not bare pip) so the pip/setuptools self-pin does
        # not trip pip's "to modify pip, run ..." guard.
        Step 'pip install (require-hashes)' {
            & $VenvPy -m pip install --require-hashes -r requirements.txt -r requirements-dev.txt
        } | Out-Null
        Pop-Location
    }
}

if ($Mode -in @('test','all')) {
    Push-Location $Backend
    Step 'pytest (triage, no coverage)' {
        & $VenvPy -m pytest -q --no-cov --tb=short -p no:cacheprovider -ra $PytestArgs.Split(' ', [StringSplitOptions]::RemoveEmptyEntries)
    } | Out-Null
    Pop-Location
}

if ($Mode -eq 'cov') {
    Push-Location $Backend
    Step 'pytest (full + 70% coverage gate)' {
        & $VenvPy -m pytest --tb=short -p no:cacheprovider -ra $PytestArgs.Split(' ', [StringSplitOptions]::RemoveEmptyEntries)
    } | Out-Null
    Pop-Location
}

if ($Mode -eq 'docker') {
    Step 'docker build backend (python:3.13-slim, --require-hashes)' {
        & docker build -t netmapper-backend:py313 $Backend
    } | Out-Null
}

Write-Host ""
if ($overall -eq 0) {
    Write-Host "==================== RESULT: ALL STEPS OK ====================" -ForegroundColor Green
} else {
    Write-Host "==================== RESULT: FAILURES ABOVE ====================" -ForegroundColor Red
}
Write-Host "Full log: $Log"
try { Stop-Transcript | Out-Null } catch {}
exit $overall
