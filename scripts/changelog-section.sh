#!/usr/bin/env bash
# Print the CHANGELOG.md section of one version, without its heading.
#
#   scripts/changelog-section.sh 0.1.3 [CHANGELOG.md]
#
# The section starts at the line "## [<version>]" (a date may follow) and
# ends before the next "## " heading. Exits 1 when the heading is missing or
# the section has no text, so a release cannot go out without its notes.
# The release workflow uses it for the "What's changed" part of the GitHub
# Release, and checks it before anything is built.
set -euo pipefail

version="${1:?usage: changelog-section.sh <version> [CHANGELOG.md]}"
file="${2:-CHANGELOG.md}"

section="$(awk -v head="## [${version}]" '
  index($0, head) == 1 { found = 1; next }
  found && /^## / { exit }
  found { print }
' "$file")"

# Drop leading and trailing blank lines.
section="$(printf '%s\n' "$section" | sed -e '/./,$!d' | tac | sed -e '/./,$!d' | tac)"

if [ -z "$section" ]; then
  echo "CHANGELOG.md has no section \"## [${version}]\" with text." >&2
  exit 1
fi
printf '%s\n' "$section"
