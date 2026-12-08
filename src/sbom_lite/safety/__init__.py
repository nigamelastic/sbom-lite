"""Read-only enforcement.

This package exists so that the read-only guarantee is a runtime property, not a promise in a
document. See ``docs/safety-review.md`` for the threat model.
"""

from __future__ import annotations

from sbom_lite.safety.read_guard import (
    ReadOnlyGuard,
    ReadOnlyViolation,
    Violation,
    read_only_guard,
)

__all__ = ["ReadOnlyGuard", "ReadOnlyViolation", "Violation", "read_only_guard"]
