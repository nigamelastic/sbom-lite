#!/usr/bin/env bash
# Create or update the labels and milestones used by the triage process.
# Requires the GitHub CLI, authenticated with repository admin permission.
#
#   tools/setup_github.sh [owner/repo]
#
# Safe to run repeatedly: labels are updated in place, milestones are only created once.

set -euo pipefail

REPO="${1:-nigamelastic/sbom-lite}"

label() {
  gh label create "$1" --repo "$REPO" --color "$2" --description "$3" --force >/dev/null
  printf 'label: %s\n' "$1"
}

milestone() {
  if gh api "repos/$REPO/milestones?state=all" --jq '.[].title' | grep -qx "$1"; then
    return
  fi
  gh api --method POST "repos/$REPO/milestones" \
    -f title="$1" \
    -f description="$2" >/dev/null
  printf 'milestone: %s\n' "$1"
}

label "needs-triage" "fbca04" "New issue waiting for a maintainer"
label "needs-repro" "d4c5f9" "Waiting for a minimal synthetic reproduction"
label "needs-design" "c5def5" "Problem understood, approach not decided"
label "accepted" "0e8a16" "Agreed work, ready for a task card"
label "blocked" "b60205" "Waiting on another issue, release, or decision"
label "security" "b60205" "Security-sensitive; follow SECURITY.md"
label "task" "1d76db" "Tracked work with a TASKS.md card"
label "dependencies" "0366d6" "Dependency or CI update"
label "area:collectors" "5319e7" "src/sbom_lite/collectors"
label "area:identifiers" "5319e7" "src/sbom_lite/identifiers"
label "area:exporters" "5319e7" "src/sbom_lite/exporters"
label "area:cli" "5319e7" "src/sbom_lite/cli.py and commands"
label "area:docs" "5319e7" "Documentation and process"
label "priority:high" "d73a4a" "Correctness or safety problem, or release blocker"
label "priority:medium" "fbca04" "Current or next milestone"
label "priority:low" "c2e0c6" "Nice to have, no promised date"

milestone "M0 Foundation" "Package, CI, read-only guard, component model, synthetic index"
milestone "M1 System collectors" "dpkg/rpm/apk and container layer reader"
milestone "M2 Language collectors" "pip, npm, gem, cargo, Go"
milestone "M3 Identification and review" "Hash matching, heuristics, review queue, corpus metrics"
milestone "M4 Exporters and diff" "CycloneDX 1.5, SPDX 2.3, diff"
milestone "M5 CLI and pilot" "Full CLI, docs, pilot notes, release"

printf 'GitHub labels and milestones synced for %s\n' "$REPO"
