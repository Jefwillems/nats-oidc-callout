#!/usr/bin/env bash
# Computes the next SemVer version from Conventional Commits since the latest stable vX.Y.Z tag.
#   feat:                          -> minor
#   fix: / perf: / revert:         -> patch
#   type!: or BREAKING CHANGE:     -> major
# Other types (chore, ci, docs, test, ...) do not trigger a stable release.
# When PRERELEASE_ID is set, a pre-release is always produced (at least a patch bump).
set -euo pipefail

prerelease_id="${PRERELEASE_ID:-}"

if [[ -n "$prerelease_id" && ! "$prerelease_id" =~ ^[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*$ ]]; then
  echo "Invalid PRERELEASE_ID '$prerelease_id'" >&2
  exit 1
fi

last_tag="$(git tag --list 'v*' --merged HEAD --sort=-v:refname | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | head -n 1 || true)"

if [[ -n "$last_tag" ]]; then
  range="${last_tag}..HEAD"
  IFS=. read -r major minor patch <<<"${last_tag#v}"
else
  range="HEAD"
  major=0 minor=0 patch=0
fi

bump=0 # 0=none 1=patch 2=minor 3=major
breaking_subject='^[A-Za-z]+(\([^)]*\))?!:'
feat_subject='^feat(\([^)]*\))?:'
patch_subject='^(fix|perf|revert)(\([^)]*\))?:'

while IFS= read -r -d '' message; do
  message="${message#$'\n'}"
  subject="${message%%$'\n'*}"
  if [[ "$subject" =~ $breaking_subject ]] || grep -qE '^BREAKING[ -]CHANGE:' <<<"$message"; then
    bump=3
    break
  elif [[ "$subject" =~ $feat_subject ]]; then
    ((bump < 2)) && bump=2
  elif [[ "$subject" =~ $patch_subject ]]; then
    ((bump < 1)) && bump=1
  fi
done < <(git log --no-merges --format='%B%x00' "$range")

if [[ -n "$prerelease_id" && $bump -eq 0 ]]; then
  bump=1
fi

case $bump in
  3) major=$((major + 1)) minor=0 patch=0 ;;
  2) minor=$((minor + 1)) patch=0 ;;
  1) patch=$((patch + 1)) ;;
esac

version=""
if ((bump > 0)); then
  version="${major}.${minor}.${patch}"
  [[ -n "$prerelease_id" ]] && version="${version}-${prerelease_id}"
fi

echo "last_tag=${last_tag:-none} version=${version:-none}" >&2

if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  {
    echo "version=${version}"
    echo "major=${major}"
    echo "minor=${minor}"
  } >>"$GITHUB_OUTPUT"
else
  echo "$version"
fi
