"""Shared pytest fixtures.

``assert_read_only`` is the enforcement point for the project's central promise: a collector may
read a target but must never write to it, and must never start a process. Use it in every
collector and heuristic test.
"""

from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import pytest
from hypothesis import settings

from sbom_lite.models import Component, Evidence, Method
from sbom_lite.safety.read_guard import ReadOnlyGuard

# Fuzzing must stay fast and offline: cap examples, allow a generous per-example deadline, and
# keep no local example database (so a run never writes into the repository).
settings.register_profile("sbom-lite", max_examples=50, deadline=1000, database=None)
settings.load_profile("sbom-lite")


@pytest.fixture
def assert_read_only(tmp_path: Path) -> Iterator[ReadOnlyGuard]:
    """Run the test under the read-only guard and fail if anything tried to write.

    The fixture depends on ``tmp_path`` so pytest creates its temporary directory *before* the
    guard is installed; otherwise pytest's own directory creation would trip the guard.
    """
    guard = ReadOnlyGuard()
    with guard:
        yield guard


@pytest.fixture(scope="session")
def repo_root() -> Path:
    """Path to the repository root, for tests that need committed fixtures."""
    return Path(__file__).resolve().parents[1]


@pytest.fixture
def sample_components() -> list[Component]:
    """Three components that between them exercise every exporter branch."""
    return [
        Component(
            name="libsynthetic-alpha",
            version="0.1.0",
            confidence=0.95,
            method=Method.HASH_INDEX,
            evidence=[
                Evidence(type="hash", algorithm="sha256", value="a" * 64),
                Evidence(type="file", path="opt/lib/libalpha.so", line=1),
            ],
            license="MIT",
        ),
        Component(
            name="synthetic-inferred",
            version="2.0",
            confidence=0.3,
            method=Method.INFERRED,
            evidence=[Evidence(type="file", path="opt/bin/app", offset=128)],
            license="Synthetic Custom License",
            notes="guessed from a version string in a binary",
        ),
        Component(
            name="synthetic-unlicensed",
            version=None,
            confidence=0.9,
            method=Method.PACKAGE_DB,
            evidence=[Evidence(type="file", path="var/lib/dpkg/status", line=4)],
        ),
    ]
