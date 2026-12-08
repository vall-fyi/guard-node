#!/bin/sh
# Bumps VERSION, commits, tags vX.Y.Z and pushes main + the tag; .github/workflows/release.yml does the rest.
#   sh scripts/release.sh [patch|minor|major|X.Y.Z]     (default: patch)
set -eu
cd "$(dirname "$0")/.."
[ "$(git rev-parse --abbrev-ref HEAD)" = main ] || { echo "release from main" >&2; exit 1; }
[ -z "$(git status --porcelain)" ] || { echo "the working tree isn't clean" >&2; exit 1; }
git fetch -q origin main && [ "$(git rev-parse HEAD)" = "$(git rev-parse origin/main)" ] || { echo "main isn't in sync with origin/main" >&2; exit 1; }
cur=$(cat VERSION)
IFS=. read -r ma mi pa <<EOV
$cur
EOV
case "${1:-patch}" in
  patch) v=$ma.$mi.$((pa + 1)) ;; minor) v=$ma.$((mi + 1)).0 ;; major) v=$((ma + 1)).0.0 ;;
  [0-9]*.[0-9]*.[0-9]*) v=$1 ;; *) echo "usage: $0 [patch|minor|major|X.Y.Z]" >&2; exit 1 ;;
esac
git rev-parse -q --verify "refs/tags/v$v" >/dev/null && { echo "tag v$v exists" >&2; exit 1; }
echo "$v" > VERSION
git commit -q -m "Release $v" VERSION
git tag -a "v$v" -m "guard-node $v"
git push -q origin main "v$v"
echo "pushed v$v: https://github.com/vall-fyi/guard-node/actions/workflows/release.yml"
