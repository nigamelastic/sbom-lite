"""Tests for bounded reads and the safe directory walk."""

from __future__ import annotations

import os
from pathlib import Path

from sbom_lite.safefs import (
    Deadline,
    is_within,
    read_text_bounded,
    relative_posix,
    safe_path,
    walk_files,
)


class _AdvancingClock:
    """A monotonic-like clock that advances on every reading."""

    def __init__(self, step: float) -> None:
        self.value = 0.0
        self.step = step

    def __call__(self) -> float:
        self.value += self.step
        return self.value


def test_read_text_bounded_reads_small_file(tmp_path: Path) -> None:
    path = tmp_path / "small.txt"
    path.write_text("hello", encoding="utf-8")

    result = read_text_bounded(path)

    assert result.text == "hello"
    assert result.size == 5
    assert result.truncated is False


def test_read_text_bounded_truncates_at_cap(tmp_path: Path) -> None:
    path = tmp_path / "large.bin"
    path.write_bytes(b"a" * 32)

    result = read_text_bounded(path, max_bytes=16)

    assert result.text == "a" * 16
    assert result.size == 16
    assert result.truncated is True


def test_read_text_bounded_replaces_invalid_utf8(tmp_path: Path) -> None:
    path = tmp_path / "bad.bin"
    path.write_bytes(b"ok\xffbad")

    result = read_text_bounded(path)

    assert "ok" in result.text
    assert "\ufffd" in result.text
    assert result.truncated is False


def test_path_containment(tmp_path: Path) -> None:
    inside = tmp_path / "inside"
    inside.mkdir()

    assert is_within(tmp_path, tmp_path)
    assert is_within(tmp_path, inside)
    assert not is_within(tmp_path, tmp_path.parent)
    assert not is_within(tmp_path, Path("/etc/passwd"))


def test_safe_path_rejects_escape(tmp_path: Path) -> None:
    assert safe_path(tmp_path, "var", "lib", "dpkg", "status") is not None
    assert safe_path(tmp_path, "..", "outside") is None
    assert safe_path(tmp_path, "var", "..", "..", "outside") is None


def test_relative_posix_uses_forward_slashes(tmp_path: Path) -> None:
    assert relative_posix(tmp_path, tmp_path / "var" / "lib") == "var/lib"
    assert relative_posix(tmp_path, Path("/elsewhere")) == "/elsewhere"


def test_walk_files_is_sorted_and_skips_specials(tmp_path: Path) -> None:
    (tmp_path / "b.txt").write_text("b", encoding="utf-8")
    (tmp_path / "a.txt").write_text("a", encoding="utf-8")
    nested = tmp_path / "nested"
    nested.mkdir()
    (nested / "c.txt").write_text("c", encoding="utf-8")
    os.mkfifo(tmp_path / "pipe")
    (tmp_path / "escape").symlink_to("/etc/passwd")

    result = walk_files(tmp_path)

    assert [path.name for path in result.files] == ["a.txt", "b.txt", "c.txt"]
    reasons = {skipped.path: skipped.reason for skipped in result.skipped}
    assert reasons["pipe"] == "not a regular file"
    assert reasons["escape"] == "symlink escapes scan root"


def test_walk_files_allows_symlink_inside_root(tmp_path: Path) -> None:
    target = tmp_path / "real.txt"
    target.write_text("data", encoding="utf-8")
    (tmp_path / "link.txt").symlink_to(target)

    result = walk_files(tmp_path)

    assert {path.name for path in result.files} == {"real.txt", "link.txt"}
    assert result.skipped == []


def test_walk_files_respects_file_limit(tmp_path: Path) -> None:
    for name in ("a", "b", "c"):
        (tmp_path / name).write_text(name, encoding="utf-8")

    result = walk_files(tmp_path, max_files=2)

    assert len(result.files) == 2
    assert result.hit_file_limit is True
    assert result.timed_out is False
    assert any("file limit" in skipped.reason for skipped in result.skipped)


def test_deadline_reports_elapsed_and_remaining() -> None:
    clock = _AdvancingClock(step=0.5)
    deadline = Deadline(2.0, clock=clock)

    assert deadline.elapsed() == 0.5
    assert deadline.remaining() == 1.0
    assert deadline.expired() is False
    assert deadline.expired() is True
    assert deadline.remaining() == 0.0


def test_deadline_rejects_non_positive_budget() -> None:
    try:
        Deadline(0)
    except ValueError as exc:
        assert "greater than zero" in str(exc)
    else:  # pragma: no cover - only reached if validation regresses
        raise AssertionError("Deadline(0) should raise ValueError")


def test_walk_files_stops_at_deadline(tmp_path: Path) -> None:
    for name in ("a", "b", "c"):
        (tmp_path / name).write_text(name, encoding="utf-8")

    deadline = Deadline(1.0, clock=_AdvancingClock(step=0.6))
    result = walk_files(tmp_path, deadline=deadline)

    assert result.timed_out is True
    assert len(result.files) == 1
    assert any("time budget" in skipped.reason for skipped in result.skipped)
