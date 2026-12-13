"""Tests for credential redaction."""

from __future__ import annotations

import pytest

from sbom_lite.redact import contains_credential, redact


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        (
            "key AKIAIOSFODNN7EXAMPLE here",
            "AKIAIOSFODNN7EXAMPLE",
        ),  # trufflehog:ignore synthetic fixture
        ("token ghp_" + "a" * 36, "ghp_" + "a" * 36),
        (
            "slack xoxb-1234567890-abcdef",
            "xoxb-1234567890-abcdef",
        ),  # trufflehog:ignore synthetic fixture
        (
            "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0."
            "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
            "eyJhbGciOiJIUzI1NiJ9",
        ),
        ("password=hunter2", "hunter2"),
        ("api_key: 'abcd1234efgh'", "abcd1234efgh"),
        ("client_secret=verysecretvalue", "verysecretvalue"),
        ("Bearer abcdefghijklmnopqrstuvwxyz", "abcdefghijklmnopqrstuvwxyz"),
        ("Authorization: Basic dXNlcjpwYXNz", "dXNlcjpwYXNz"),
        ("postgres://app:s3cr3t@db.example/db", "s3cr3t"),  # trufflehog:ignore synthetic fixture
        (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIBfakefakefake\n"
            "-----END RSA PRIVATE KEY-----",  # trufflehog:ignore synthetic fixture
            "MIIBfakefakefake",
        ),
    ],
)
def test_redacts_credentials(text: str, secret: str) -> None:
    redacted = redact(text)
    assert secret not in redacted
    assert "REDACTED" in redacted


@pytest.mark.parametrize(
    "text",
    [
        "libsynthetic-alpha-1.2.3.so",
        "pkg:generic/libexample@1.2.3",
        "https://example.com/docs/index.html",
        "var/lib/dpkg/status",
        "version 3.1.4",
        "[REDACTED]",
    ],
)
def test_leaves_ordinary_text_alone(text: str) -> None:
    assert redact(text) == text
    assert not contains_credential(text)


def test_redaction_is_idempotent() -> None:
    once = redact("password=hunter2 token=abcdef")
    assert redact(once) == once


def test_contains_credential_detects() -> None:
    assert contains_credential("password=hunter2")
    assert not contains_credential("nothing to see")


def test_unterminated_private_key_is_redacted_to_end() -> None:
    text = "prefix -----BEGIN PRIVATE KEY-----\nMIIBfakefake\nsuffix"  # trufflehog:ignore
    redacted = redact(text)
    assert "MIIBfakefake" not in redacted
    assert "suffix" not in redacted
