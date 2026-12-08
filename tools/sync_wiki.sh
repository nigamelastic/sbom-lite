#!/usr/bin/env bash
# Copy docs/wiki/*.md into the GitHub wiki repository.
#
#   tools/sync_wiki.sh [owner/repo]
#
# GitHub creates the wiki Git repository only after the first page is saved in the web UI.
# If the clone fails, open https://github.com/<owner>/<repo>/wiki, save a Home page once,
# then rerun this script.

set -euo pipefail

REPO="${1:-nigamelastic/sbom-lite}"
WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT

if ! git clone "https://github.com/${REPO}.wiki.git" "$WORKDIR/wiki" 2>/dev/null; then
  cat >&2 <<MSG
error: the wiki repository for ${REPO} is not initialised.

Open https://github.com/${REPO}/wiki in a browser, create the first page (title: Home),
save it, then run this script again. The script will replace the placeholder page.
MSG
  exit 1
fi

cd "$WORKDIR/wiki"
for page in "$OLDPWD"/docs/wiki/*.md; do
  name="$(basename "$page")"
  [ "$name" = "README.md" ] && continue
  cp "$page" "$name"
done

git add -A
if git diff --cached --quiet; then
  echo "wiki already up to date"
  exit 0
fi
git -c user.name="sbom-lite bot" -c user.email="contributor@example.invalid" \
  commit -m "Sync wiki pages from docs/wiki"
git push origin HEAD
