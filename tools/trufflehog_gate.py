#!/usr/bin/env python3
"""Fail when TruffleHog finds a secret in git history outside the documented synthetic fixture.

The scan runs offline: ``--no-verification`` keeps any candidate credential from being sent to a
third-party verifier. Only the exact fake Postgres URI used by the redaction tests is allowlisted;
the current tree is separately scanned with ``trufflehog filesystem --fail``.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
EXCLUDE_PATHS = ROOT / ".github" / "trufflehog-exclude.txt"

#: The synthetic credential in tests/test_redact.py. TruffleHog normalises the URI by adding the
#: default port, so the allowlist uses the normalised value.
ALLOWED_SYNTHETIC = {
    "postgres://app:s3cr3t@db.example:5432"  # trufflehog:ignore synthetic fixture
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=ROOT)
    parser.add_argument("--trufflehog", default=shutil.which("trufflehog") or "trufflehog")
    args = parser.parse_args()

    command = [
        args.trufflehog,
        "git",
        f"file://{args.repo.resolve()}",
        "--no-update",
        "--no-verification",
        "--json",
        "--exclude-paths",
        str(EXCLUDE_PATHS),
    ]
    try:
        completed = subprocess.run(  # noqa: S603 - fixed scanner command
            command,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        print(f"error: cannot run trufflehog: {exc}", file=sys.stderr)
        return 2

    if completed.returncode not in {0, 183}:
        print(completed.stderr, file=sys.stderr)
        return 2

    findings = []
    for line in completed.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            findings.append(json.loads(line))
        except json.JSONDecodeError:
            continue

    unexpected = [finding for finding in findings if finding.get("Raw") not in ALLOWED_SYNTHETIC]
    for finding in unexpected:
        git = finding.get("SourceMetadata", {}).get("Data", {}).get("Git", {})
        commit = git.get("commit", "")[:10]
        print(
            f"unexpected {finding.get('DetectorName', 'secret')} finding in "
            f"{git.get('file', 'unknown')} at {commit or 'unknown'}",
            file=sys.stderr,
        )
    if unexpected:
        return 1

    print(f"secret history scan: {len(findings)} allowlisted synthetic finding(s), 0 unexpected")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
