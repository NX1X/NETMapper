# Regenerate the hash-locked backend requirements from the .in source files.
#
#   powershell -ExecutionPolicy Bypass -File scripts/lock-deps.ps1
#   powershell -ExecutionPolicy Bypass -File scripts/lock-deps.ps1 --upgrade
#
# (-ExecutionPolicy Bypass avoids the default "running scripts is disabled"
#  restriction without changing any machine-wide setting.)
#
# Without arguments, existing pins that still resolve are kept. --upgrade
# moves every package, transitive ones included, to the newest release before
# the cutoff. Any arguments are passed to every pip-compile call.
#
# Produces backend/requirements.txt, backend/requirements-dev.txt and
# backend/requirements-test.txt with --generate-hashes (every package pinned
# to a sha256). If an optional plugin tree with a requirements.in is present,
# it also locks that tree, constrained to Core's requirements.txt. pip then
# refuses to install anything whose artifact does not match a recorded hash,
# which is the core defense against a malicious/typosquatted/compromised
# package being substituted for a legitimate one, on top of PyPI's TLS.
#
# Cooldown cutoff: every compile passes --uploaded-prior-to=<cutoff>, so pip
# ignores any file uploaded to PyPI after the cutoff, for direct AND
# transitive packages.
#   Default : the value in backend/lock-cutoff.txt (the one place to change
#             it; the CI drift checks read the same file).
#   Override: $env:NETMAPPER_LOCK_CUTOFF = "2026-11-28T00:00:00Z" (one-off
#             only: CI recompiles with the file value).
#
# Requires network access to PyPI. Run it whenever you edit a *.in file.

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$RepoRoot = Split-Path -Parent $PSScriptRoot
$Backend  = Join-Path $RepoRoot "backend"
$PluginDir = Join-Path $RepoRoot "ee"   # optional plugin tree, absent in a plain Core checkout
$ExtraArgs = @($args)

if ($env:NETMAPPER_LOCK_CUTOFF) {
    $Cutoff = $env:NETMAPPER_LOCK_CUTOFF.Trim()
} else {
    $Cutoff = Get-Content (Join-Path $Backend "lock-cutoff.txt") |
        Where-Object { $_.Trim() -ne "" -and -not $_.Trim().StartsWith("#") } |
        Select-Object -First 1
    if ($Cutoff) { $Cutoff = $Cutoff.Trim() }
}
if (-not $Cutoff) { throw "No cutoff found in backend/lock-cutoff.txt." }
Write-Host "==> Cooldown cutoff: only files uploaded before $Cutoff"

# The lock MUST be generated on the same Python as production (Dockerfile +
# CI use 3.13). pip-compile bakes Python-version-specific environment markers
# and wheel sets into the hashes, and the strict supply-chain workflow
# recompiles on 3.13 and fails on any diff - so a lock built on 3.11/3.12/3.14
# would make CI red even though it is "valid". Prefer "py -3.13"; fall back to
# any python only if it actually reports 3.13.x.
function Resolve-Python {
    $candidates = @(
        @{ Exe = "py";      Args = @("-3.13") },
        @{ Exe = "python";  Args = @() },
        @{ Exe = "python3"; Args = @() },
        @{ Exe = "py";      Args = @("-3") }
    )
    foreach ($cand in $candidates) {
        if (-not (Get-Command $cand.Exe -ErrorAction SilentlyContinue)) { continue }
        try {
            $ver = (& $cand.Exe @($cand.Args + @("-c", "import sys;print('%d.%d'%sys.version_info[:2])")) 2>$null)
        } catch { continue }
        if ($LASTEXITCODE -eq 0 -and $ver -eq "3.13") { return $cand }
    }
    throw "Python 3.13 is required to generate a lock that matches the Docker/CI runtime, but no 3.13 interpreter was found. Install Python 3.13 from https://www.python.org/downloads/ (it can coexist with 3.14 via the 'py' launcher), then re-run. To override anyway set `$env:NETMAPPER_ALLOW_PY_MISMATCH='1'` (NOT recommended - CI will reject the resulting lock)."
}

if ($env:NETMAPPER_ALLOW_PY_MISMATCH -eq "1") {
    $PyLauncher = @{ Exe = "py"; Args = @("-3") }
    Write-Warning "NETMAPPER_ALLOW_PY_MISMATCH=1 set - using newest Python. The strict supply-chain CI job WILL fail if this is not 3.11."
} else {
    $PyLauncher = Resolve-Python
}
Write-Host ("==> Using interpreter: {0} {1}" -f $PyLauncher.Exe, ($PyLauncher.Args -join ' '))

Write-Host "==> Creating isolated build venv"
$Venv = Join-Path $env:TEMP "netmapper-lock-venv"
if (Test-Path $Venv) { Remove-Item -Recurse -Force $Venv }
& $PyLauncher.Exe @($PyLauncher.Args + @("-m", "venv", $Venv))
if ($LASTEXITCODE -ne 0) { throw "Failed to create venv (python -m venv exited $LASTEXITCODE)." }
$Py = Join-Path $Venv "Scripts\python.exe"

Write-Host "==> Installing pip-tools (pinned)"
# Must match scripts/lock-deps.sh, .github/workflows/supply-chain.yml and
# .github/workflows/lockfile-hygiene.yml. pip-tools was pinned to 7.4.1 here
# while the shell script said 7.5.3, so the two scripts produced different
# locks. The pip version changes the resolved versions too, not only the
# header comment. pip-tools 7.7.0 needs pip>=26.2.2 and supports pip up to
# 26.3. pip is upgraded first so it understands --uploaded-prior-to.
& $Py -m pip install --upgrade "pip==26.3"
if ($LASTEXITCODE -ne 0) { throw "pip upgrade failed." }
& $Py -m pip install "--uploaded-prior-to=$Cutoff" "pip-tools==7.7.0"
if ($LASTEXITCODE -ne 0) { throw "pip-tools install failed." }

Push-Location $Backend
try {
    # Keep the pip-compile header: Renovate's pip-compile manager uses it to
    # discover the lock files and refresh hashes automatically.
    $common = @(
        "--generate-hashes",
        "--allow-unsafe",          # pin setuptools/pip build deps too
        "--strip-extras",          # deterministic output
        "--uploaded-prior-to=$Cutoff"
    ) + $ExtraArgs

    Write-Host "==> Compiling requirements.txt"
    & $Py -m piptools compile @common --output-file=requirements.txt requirements.in
    if ($LASTEXITCODE -ne 0) { throw "pip-compile failed for requirements.txt." }

    Write-Host "==> Compiling requirements-dev.txt"
    & $Py -m piptools compile @common --output-file=requirements-dev.txt requirements-dev.in
    if ($LASTEXITCODE -ne 0) { throw "pip-compile failed for requirements-dev.txt." }

    Write-Host "==> Compiling requirements-test.txt"
    & $Py -m piptools compile @common --output-file=requirements-test.txt requirements-test.in
    if ($LASTEXITCODE -ne 0) { throw "pip-compile failed for requirements-test.txt." }

    if (Test-Path (Join-Path $PluginDir "requirements.in")) {
        Write-Host "==> Compiling the plugin tree's requirements.txt (constrained to Core's requirements.txt)"
        Push-Location $PluginDir
        try {
            & $Py -m piptools compile @common "--constraint=../backend/requirements.txt" `
                --output-file=requirements.txt requirements.in
            if ($LASTEXITCODE -ne 0) { throw "pip-compile failed for the plugin tree's requirements.txt." }
        }
        finally {
            Pop-Location
        }
    }

    Write-Host "==> Done. Review the diff and commit the requirements*.txt files."
}
finally {
    Pop-Location
}
