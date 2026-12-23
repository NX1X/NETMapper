#!/usr/bin/env bash
# Prove that a NETMapper Core tree holds only Core code.
#
#   scripts/check-core-boundary.sh [--patterns FILE] [DIR]
#
# DIR defaults to the repository root. FILE (or the CORE_LEAK_PATTERNS_FILE
# environment variable) is an optional file of extra patterns: one grep -E
# pattern per line, blank lines and lines that start with '#' are skipped.
# On a hit of an extra pattern, only the file name and line number are
# printed, never the line or the pattern, so a private pattern list stays
# private in a public CI log.
#
# Exit 0: all checks passed. Exit 1: a check failed or could not run.
# GitHub CI runs this on every pull request and push to main
# (.github/workflows/core-boundary.yml).
#
# The patterns below are written so that this file does not match them
# itself (for example netmapper[_]pro), so the script needs no exclusion.
set -euo pipefail

usage() { echo "usage: check-core-boundary.sh [--patterns FILE] [DIR]" >&2; exit 1; }

PATTERNS_FILE="${CORE_LEAK_PATTERNS_FILE:-}"
DIR=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --patterns) [ "$#" -ge 2 ] || usage; PATTERNS_FILE="$2"; shift 2 ;;
    -h|--help) usage ;;
    -*) usage ;;
    *) [ -z "$DIR" ] || usage; DIR="$1"; shift ;;
  esac
done
if [ -z "$DIR" ]; then DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; fi
cd "$DIR"

fail=0
check() { # check <description> <grep -E pattern> [extra grep args...]
  local desc="$1" pat="$2"; shift 2
  local hits rc=0
  # --exclude=.git as well as --exclude-dir=.git: in a git worktree (and a
  # submodule) .git is a file that holds the absolute path of the real git
  # directory, which the personal-paths check would report.
  hits="$(command grep -rInE "$pat" --exclude-dir=.git --exclude=.git --exclude-dir=node_modules "$@" .)" || rc=$?
  # grep exits 0 on a match, 1 on no match, 2+ on error. Fail closed: an
  # error (bad pattern, unreadable file) must never read as "no leaks".
  if [ "$rc" -eq 1 ]; then return 0; fi
  if [ "$rc" -ne 0 ]; then
    echo "BOUNDARY CHECK ERROR (grep exit $rc): $desc" >&2
  else
    echo "BOUNDARY CHECK FAILED: $desc" >&2
    echo "$hits" | head -20 >&2
  fi
  fail=1
}

# --- generic checks -----------------------------------------------------------
check "imports of a private extension package"   '^[[:space:]]*(from|import) netmapper[_]pro' --include='*.py'
check "imports of a private extension UI module" "from ['\"](\.\./)+(pro|extension-ui)/" --include='*.ts' --include='*.tsx'
check "private extension package name"          'netmapper[_]pro'
# The distribution name in any case and with '-', '_' or '.' between the two
# words. A letter, digit or '_' after it is not a hit, so the
# NETMAPPER_PROBE_* settings and the netmapper-prometheus container pass.
check "private extension distribution name"     'netmapper[-_.]pro([^[:alnum:]_]|$)' -i
# The old names of the extension UI hook (renamed to extension-ui in 0.2.0)
# must never come back. CHANGELOG.md records the rename, so it is skipped.
check "old extension UI alias"                  '@netmapper[/]pro([^[:alnum:]_]|$)' --exclude='CHANGELOG.md'
check "old extension UI variable"               'NETMAPPER[_]PRO[_]UI' --exclude='CHANGELOG.md'
check "personal filesystem paths"     '/home/[a-z0-9_-]+/|/mnt/[a-z]/tech-projects'
check "Keygen licensing code"         'api\.keygen\.sh|KEYGEN[_]ACCOUNT_ID|NETMAPPER[_]LICENSE_' --exclude-dir=alembic
# A real PEM block has the header alone on its line (or closing a string
# literal). UI placeholder text that merely mentions the header does not.
# The excluded tests hold truncated fakes (one line of key body) that do not
# parse as keys. gitleaks allows the same files (.gitleaks.toml).
check "private key material"          'BEGIN ((RSA|EC|OPENSSH|DSA|ENCRYPTED) )?PRIVATE KEY-----(\\n)?["'"'"']?[[:space:]]*$' --exclude='test_switch_ssh_key.py' --exclude='test_switch_update.py' --exclude='Switches.test.tsx'

# Local databases and secrets must never be in the tree, tracked or not.
stray="$(find . -path ./.git -prune -o -path ./node_modules -prune -o \( -name '*.db' -o -name '*.db-*' -o -name '*.sqlite' -o -name '*.sqlite3' -o -name '.env' -o -name '*.pem' -o -name '*.key' \) -print | grep -v '/\.mypy_cache/' || true)"
if [ -n "$stray" ]; then echo "BOUNDARY CHECK FAILED: database, .env or key files present" >&2; echo "$stray" | head >&2; fail=1; fi

# Private extension code, the extension UI drop-in folder (old and new name),
# the old names of the hook files and private working files must not exist in
# a Core tree.
for f in ee frontend/src/pro frontend/src/extension-ui frontend/pro-alias.ts \
  frontend/src/extensions/pro-stub.ts CLAUDE.md brand .gitlab-ci.yml; do
  if [ -e "$f" ]; then echo "BOUNDARY CHECK FAILED: $f exists in the Core tree" >&2; fail=1; fi
done

if ! { [ -f LICENSE ] && grep -q "GNU AFFERO GENERAL PUBLIC LICENSE" LICENSE; }; then
  echo "BOUNDARY CHECK FAILED: LICENSE is not the AGPL" >&2; fail=1
fi

# --- extra patterns (optional, private) ---------------------------------------
if [ -n "$PATTERNS_FILE" ]; then
  if [ ! -r "$PATTERNS_FILE" ]; then
    echo "BOUNDARY CHECK ERROR: the extra pattern file cannot be read" >&2
    fail=1
  else
    clean="$(mktemp)"
    chmod 600 "$clean"
    trap 'rm -f "$clean"' EXIT
    # Drop CR (a secret pasted from Windows), blank lines and comments.
    tr -d '\r' < "$PATTERNS_FILE" | grep -vE '^[[:space:]]*(#|$)' > "$clean" || true
    count="$(wc -l < "$clean" | tr -d ' ')"
    if [ "$count" -eq 0 ]; then
      echo "notice: the extra pattern file has no patterns" >&2
    else
      rc=0
      # Lock files are skipped: their hashes can contain short patterns by
      # chance. grep's own error text is dropped so it cannot echo a pattern.
      hits="$(command grep -rIlE -f "$clean" --exclude-dir=.git --exclude=.git --exclude-dir=node_modules \
        --exclude='package-lock.json' --exclude='requirements*.txt' . 2>/dev/null)" || rc=$?
      if [ "$rc" -eq 1 ]; then
        echo "extra patterns: $count checked, no hits"
      elif [ "$rc" -ne 0 ]; then
        echo "BOUNDARY CHECK ERROR (grep exit $rc): extra patterns (check the pattern syntax)" >&2
        fail=1
      else
        echo "BOUNDARY CHECK FAILED: a private pattern matched (file:line below)" >&2
        while IFS= read -r f; do
          command grep -nE -f "$clean" -- "$f" 2>/dev/null | cut -d: -f1 | sed "s|^|$f:|"
        done <<< "$hits" | head -40 >&2
        fail=1
      fi
    fi
  fi
fi

if [ "$fail" -ne 0 ]; then
  echo "the tree is NOT a clean Core tree" >&2
  exit 1
fi
echo "core boundary checks passed"
