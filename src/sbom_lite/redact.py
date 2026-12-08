"""Redaction of credential-shaped strings.

Every string that may have been read from a scanned system passes through :func:`redact` before
it reaches a :class:`~sbom_lite.models.Component`, an evidence pointer, a log line, or an error
message. The function is deliberately conservative: it replaces the whole secret, not a prefix.

It is a safety net, not a detector of all secrets. A credential that looks like an ordinary word
will survive, which is one reason sbom-lite never copies file contents into its output.
"""

from __future__ import annotations

import re

REDACTED = "[REDACTED]"

_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # PEM private key blocks, including an unterminated block at end of input.
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?"
            r"(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|\Z)"
        ),
        "[REDACTED PRIVATE KEY]",
    ),
    # Whole Authorization headers, so "Bearer <token>" cannot leak a fragment.
    (
        re.compile(r"(?i)\bauthorization\b\s*[:=]\s*[^\r\n]+"),
        "authorization: [REDACTED]",
    ),
    (
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"),
        "Bearer [REDACTED]",
    ),
    # URL credentials: scheme://user:password@host
    (
        re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@"),
        r"\1[REDACTED]@",
    ),
    # Cloud and platform tokens with recognisable prefixes.
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED AWS KEY]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b"), "[REDACTED GITHUB TOKEN]"),
    (re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b"), "[REDACTED SLACK TOKEN]"),
    (
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "[REDACTED JWT]",
    ),
    # key=value and key: value assignments, preserving the key name for context.
    (
        re.compile(
            r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|"
            r"client[_-]?secret|private[_-]?key|credential)\b"
            r"\s*[:=]\s*(?P<quote>['\"]?)(?P<value>[^\s'\",;]{3,})(?P=quote)"
        ),
        r"\1=[REDACTED]",
    ),
)


def redact(text: str) -> str:
    """Return *text* with credential-shaped substrings replaced.

    The function is idempotent: passing already-redacted text through it again changes nothing.
    """
    redacted = text
    for pattern, replacement in _PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted


def contains_credential(text: str) -> bool:
    """Return whether *text* contains something :func:`redact` would change."""
    return redact(text) != text
