#!/usr/bin/env bash
# check-compose-init.sh - keep the inline init scripts in docker-compose.yml
# equal to the files in deploy/postgres-init/.
#
# docker-compose.yml carries a copy of each database init file as an inline
# config (configs: netmapper_init_*: content: |), so the compose file works
# on its own, without the deploy/postgres-init/ folder. The files in
# deploy/postgres-init/ are the source: install-baremetal.sh, restore.sh,
# Helm and the Terraform guides use them directly.
#
# Usage:
#   scripts/check-compose-init.sh           check; exit 1 and show a diff on drift
#   scripts/check-compose-init.sh --fix     rewrite the inline copies from the files
#   scripts/check-compose-init.sh [--fix] COMPOSE_FILE [INIT_DIR]
#
# The inline copy is the file with every "$" written as "$$" (Compose
# interpolates "$" in content:) and every non-empty line indented by six
# spaces. Nothing else differs.
#
# Run by CI and by backend/tests/test_compose_init_inline.py.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"

FIX=0
if [ "${1:-}" = "--fix" ]; then
  FIX=1
  shift
fi
COMPOSE="${1:-$ROOT/docker-compose.yml}"
INIT_DIR="${2:-$ROOT/deploy/postgres-init}"

# config name in docker-compose.yml : file in INIT_DIR
PAIRS="netmapper_init_roles_sh:10-netmapper-roles.sh
netmapper_init_roles_psql:netmapper-roles.psql
netmapper_init_roles_env_psql:netmapper-roles-env.psql
netmapper_init_grants_psql:netmapper-grants.psql"

[ -f "$COMPOSE" ] || { echo "check-compose-init: no $COMPOSE" >&2; exit 2; }

render() { # render FILE : the inline form of FILE, no trailing blank lines
  sed -e 's/\$/$$/g' -e 's/^./      &/' "$1" \
    | awk 'NF == 0 { blank = blank $0 "\n"; next } { printf "%s%s\n", blank, $0; blank = "" }'
}

block_range() { # block_range NAME FILE : print "START END" of the content lines
  # START is the first line after "    content: |". END is the last non-blank
  # line of the block (START - 1 when the block is empty). Prints nothing
  # when the config or its content: line is missing.
  awk -v name="$1" '
    state == 0 && /^configs:[[:space:]]*$/ { state = 1; next }
    state == 1 && /^[^[:space:]#]/ { exit }
    state == 1 && $0 ~ ("^  " name ":[[:space:]]*$") { state = 2; next }
    state == 2 && /^    content: \|[[:space:]]*$/ { start = NR + 1; end = NR; state = 3; next }
    state == 2 && /^ {0,3}[^[:space:]]/ { exit }
    state == 3 {
      if ($0 ~ /^[[:space:]]*$/) next
      if ($0 ~ /^      /) { end = NR; next }
      exit
    }
    END { if (start) print start, end }
  ' "$2"
}

status=0
while IFS=: read -r name file; do
  src="$INIT_DIR/$file"
  [ -f "$src" ] || { echo "check-compose-init: no $src" >&2; exit 2; }
  range="$(block_range "$name" "$COMPOSE")"
  if [ -z "$range" ]; then
    echo "check-compose-init: $COMPOSE has no config $name with a 'content: |' block." >&2
    exit 2
  fi
  start="${range% *}"
  end="${range#* }"

  if [ "$FIX" -eq 1 ]; then
    tmp="$(mktemp "$COMPOSE.XXXXXX")"
    {
      head -n "$((start - 1))" "$COMPOSE"
      render "$src"
      tail -n "+$((end + 1))" "$COMPOSE"
    } > "$tmp"
    if cmp -s "$tmp" "$COMPOSE"; then
      rm -f "$tmp"
    else
      cat "$tmp" > "$COMPOSE"
      rm -f "$tmp"
      echo "check-compose-init: updated $name from $file"
    fi
    continue
  fi

  if ! diff -u --label "$name (rendered from $file)" --label "$name (in $(basename "$COMPOSE"))" \
      <(render "$src") <(sed -n "${start},${end}p" "$COMPOSE"); then
    echo "check-compose-init: $name in $(basename "$COMPOSE") differs from $file." >&2
    status=1
  fi
done <<EOF
$PAIRS
EOF

if [ "$status" -ne 0 ]; then
  echo "check-compose-init: run scripts/check-compose-init.sh --fix, then review the diff." >&2
  exit 1
fi
[ "$FIX" -eq 1 ] || echo "check-compose-init: inline init scripts match deploy/postgres-init/."
