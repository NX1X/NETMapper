# Dry-run the GitHub Actions workflows locally with `act`.
#
#   powershell -ExecutionPolicy Bypass -File scripts/ci-local.ps1               # list jobs
#   powershell -ExecutionPolicy Bypass -File scripts/ci-local.ps1 supply-chain  # run one workflow
#   powershell -ExecutionPolicy Bypass -File scripts/ci-local.ps1 codeql
#
# (-ExecutionPolicy Bypass avoids the default "running scripts is disabled"
#  restriction without changing any machine-wide setting.)
#
# Requires Docker Desktop running and `act` installed
# (winget install nektos.act). Reads defaults from .actrc.
param([string]$Workflow = "")

$ErrorActionPreference = "Stop"

# winget edits the persisted PATH but the current shell keeps its old copy,
# so a freshly-installed `act` looks "not found" until a restart. Rebuild
# this session's PATH from the machine + user values to avoid that.
$env:Path = [System.Environment]::GetEnvironmentVariable("Path", "Machine") + ";" +
            [System.Environment]::GetEnvironmentVariable("Path", "User")

if (-not (Get-Command act -ErrorAction SilentlyContinue)) {
    throw "act not found even after refreshing PATH. Install it: winget install nektos.act, then open a NEW terminal. Also ensure Docker Desktop is running."
}

$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot
try {
    if ([string]::IsNullOrWhiteSpace($Workflow)) {
        Write-Host "==> Available jobs (act -l):"
        act -l
        Write-Host "`nRun one with:  powershell -File scripts/ci-local.ps1 supply-chain"
    }
    else {
        $wf = ".github/workflows/$Workflow.yml"
        if (-not (Test-Path $wf)) { throw "No workflow at $wf" }
        Write-Host "==> Running $wf with act (pull_request event)"
        # Synthetic event payload so actions that read repository.owner
        # (e.g. gitleaks-action) don't crash under act.
        act pull_request -W $wf --eventpath .github/act-event.json
    }
}
finally {
    Pop-Location
}
