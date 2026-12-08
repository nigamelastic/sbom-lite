"""Tests for the read-only guard conftest fixture itself and repository fixtures."""

from __future__ import annotations

from pathlib import Path

from sbom_lite.safety.read_guard import ReadOnlyGuard


def test_assert_read_only_fixture_is_active(assert_read_only: ReadOnlyGuard) -> None:
    assert assert_read_only.violations == []


def test_repo_root_points_at_project(repo_root: Path) -> None:
    assert (repo_root / "pyproject.toml").is_file()
    assert (repo_root / "AGENTS.md").is_file()
