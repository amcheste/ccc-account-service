#!/usr/bin/env bash
# Bump semver in VERSION, update CHANGELOG.md, and commit.
# Does not tag: release tags go on main after the develop -> main merge.
#
# Usage:
#   ./scripts/bump-version.sh major              # 1.2.3 → 2.0.0
#   ./scripts/bump-version.sh minor              # 1.2.3 → 1.3.0
#   ./scripts/bump-version.sh patch              # 1.2.3 → 1.2.4
#   ./scripts/bump-version.sh set 0.1.0-beta.1   # set any explicit version

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION_FILE="$REPO_ROOT/VERSION"
CHANGELOG_FILE="$REPO_ROOT/CHANGELOG.md"

usage() {
  echo "Usage: $0 [major|minor|patch|set <version>]" >&2
  exit 1
}

[[ $# -lt 1 ]] && usage

COMPONENT="$1"
CURRENT="$(tr -d '[:space:]' < "$VERSION_FILE")"

if [[ "$COMPONENT" == "set" ]]; then
  [[ $# -ne 2 ]] && usage
  NEW_VERSION="$2"
  if [[ ! "$NEW_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9.]+)?$ ]]; then
    echo "ERROR: '$NEW_VERSION' is not valid semver (e.g. 1.0.0 or 0.1.0-beta.1)" >&2
    exit 1
  fi
else
  [[ $# -ne 1 ]] && usage
  [[ "$COMPONENT" =~ ^(major|minor|patch)$ ]] || usage

  # Strip any pre-release suffix before incrementing
  BASE="${CURRENT%%-*}"
  if [[ ! "$BASE" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)$ ]]; then
    echo "ERROR: VERSION file contains invalid semver: '$CURRENT'" >&2
    exit 1
  fi

  MAJOR="${BASH_REMATCH[1]}"
  MINOR="${BASH_REMATCH[2]}"
  PATCH="${BASH_REMATCH[3]}"

  case "$COMPONENT" in
    major) MAJOR=$((MAJOR + 1)); MINOR=0; PATCH=0 ;;
    minor) MINOR=$((MINOR + 1)); PATCH=0 ;;
    patch) PATCH=$((PATCH + 1)) ;;
  esac

  NEW_VERSION="${MAJOR}.${MINOR}.${PATCH}"
fi

# Check before writing anything, so a failure leaves the tree untouched.
if ! grep -q '^## \[Unreleased\]$' "$CHANGELOG_FILE"; then
  echo "ERROR: CHANGELOG.md is missing '## [Unreleased]' section." >&2
  exit 1
fi

echo "▶ $CURRENT → $NEW_VERSION"
echo "$NEW_VERSION" > "$VERSION_FILE"

# Move the Unreleased entries under the new version.
awk -v ver="$NEW_VERSION" -v date="$(date +%Y-%m-%d)" '
  /^## \[Unreleased\]$/ {
    print "## [Unreleased]"
    print ""
    print "## [" ver "] - " date
    next
  }
  { print }
' "$CHANGELOG_FILE" > "${CHANGELOG_FILE}.tmp"
mv "${CHANGELOG_FILE}.tmp" "$CHANGELOG_FILE"

git -C "$REPO_ROOT" add "$VERSION_FILE" "$CHANGELOG_FILE"
git -C "$REPO_ROOT" commit -m "chore: release v${NEW_VERSION}"

echo "✓ Committed v${NEW_VERSION}"
echo "Next: open a PR to develop. Tag main after the release merge."
