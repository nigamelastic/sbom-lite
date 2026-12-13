"""Offline secret-hygiene guard for the repository.

CI runs TruffleHog over the full git history (see ``.github/workflows/ci.yml``). This test is the
fast, offline guard that runs in every pytest job: it scans tracked files for high-confidence token
formats and personal absolute paths, so a secret cannot land in a commit just because the external
scanner is unavailable.

The only allowlist is the ``trufflehog:ignore`` tag on a line, used for the synthetic credentials
that exercise the redaction tests. Broad file exclusions are deliberately not supported: a test or
fixture file can still hide a real secret.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
GIT = shutil.which("git")
IGNORE_TAG = "trufflehog:ignore"
GENERIC_HOME_USERS = frozenset({"you", "linuxbrew", "runner"})

PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("Stripe live key", re.compile(r"\bsk_live_[A-Za-z0-9]{20,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("private key", re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----")),
    (
        "credential-bearing database URI",
        re.compile(r"\b(?:postgres|postgresql|mysql|mongodb|redis)://[^\s:@/]+:[^\s@/]+@[^\s/]+"),
    ),
    (
        "private IP address",
        re.compile(
            r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}"
            r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"
        ),
    ),
    ("personal absolute path", re.compile(r"(?<![\w.-])/(?:home|Users)/([A-Za-z0-9._-]+)/")),
    ("personal Windows path", re.compile(r"C:\\Users\\([A-Za-z0-9._-]+)\\")),
)


def _ignored(text: str, position: int) -> bool:
    """Return whether the match is on or next to an explicit synthetic-fixture ignore tag."""
    start = text.rfind("\n", 0, max(0, position - 200)) + 1
    end = text.find("\n", position + 200)
    window = text[start : end if end >= 0 else len(text)]
    return IGNORE_TAG in window


def find_hygiene_findings(name: str, text: str) -> list[str]:
    """Return human-readable findings for one text file."""
    findings: list[str] = []
    for label, pattern in PATTERNS:
        for match in pattern.finditer(text):
            if _ignored(text, match.start()):
                continue
            if label.startswith("personal ") and match.group(1) in GENERIC_HOME_USERS:
                continue
            line = text.count("\n", 0, match.start()) + 1
            findings.append(f"{name}:{line}: {label}: {match.group(0)[:80]}")
    return findings


def _tracked_files() -> list[Path]:
    if GIT is None:
        pytest.skip("git is required to enumerate tracked files")
    completed = subprocess.run(  # noqa: S603 - fixed git command, no untrusted input
        [GIT, "ls-files", "-z"],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
    )
    return [ROOT / relative for relative in completed.stdout.split("\0") if relative]


def test_tracked_files_have_no_secret_like_content() -> None:
    findings: list[str] = []
    for path in _tracked_files():
        data = path.read_bytes()
        if b"\0" in data:
            continue
        findings.extend(
            find_hygiene_findings(str(path.relative_to(ROOT)), data.decode("utf-8", "replace"))
        )

    assert not findings, "possible secrets or personal paths in tracked files:\n" + "\n".join(
        findings
    )


def test_guard_detects_a_synthetic_aws_key() -> None:
    findings = find_hygiene_findings("example", "key = " + "AKIA" + "A" * 16)

    assert findings
    assert "AWS access key" in findings[0]


def test_guard_detects_a_personal_home_path() -> None:
    findings = find_hygiene_findings(
        "example", "see /home/alice/project/file.txt"
    )  # trufflehog:ignore

    assert findings
    assert "personal absolute path" in findings[0]


def test_guard_detects_a_private_ip() -> None:
    findings = find_hygiene_findings("example", "host 192.168.1.10")

    assert findings
    assert "private IP address" in findings[0]


def test_guard_allows_generic_homebrew_paths() -> None:
    assert not find_hygiene_findings("example", "/home/linuxbrew/.linuxbrew/Cellar")


def test_guard_honours_the_synthetic_fixture_tag() -> None:
    text = "postgres://app:s3cr3t@db.example/db  # trufflehog:ignore"

    assert not find_hygiene_findings("example", text)
