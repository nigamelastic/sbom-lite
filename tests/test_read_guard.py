"""Tests for the read-only guard itself.

If these fail, every other safety claim in the project is unproven. They are marked ``read_only``
so CI runs them in a dedicated job that cannot be skipped by a broader test selection.
"""

from __future__ import annotations

import builtins
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

import pytest

from sbom_lite.safety.read_guard import (
    ReadOnlyGuard,
    ReadOnlyViolation,
    read_only_guard,
)

pytestmark = pytest.mark.read_only


def test_blocks_path_write_text(assert_read_only: ReadOnlyGuard, tmp_path: Path) -> None:
    target = tmp_path / "written.txt"

    with pytest.raises(ReadOnlyViolation, match="write_text"):
        target.write_text("nope")

    assert not target.exists()
    assert assert_read_only.violations
    assert assert_read_only.violations[0].operation == "pathlib.Path.write_text"


def test_blocks_path_write_bytes(assert_read_only: ReadOnlyGuard, tmp_path: Path) -> None:
    with pytest.raises(ReadOnlyViolation):
        (tmp_path / "bytes.bin").write_bytes(b"nope")


def test_blocks_mkdir(assert_read_only: ReadOnlyGuard, tmp_path: Path) -> None:
    with pytest.raises(ReadOnlyViolation, match="mkdir"):
        (tmp_path / "new-dir").mkdir()


def test_blocks_unlink(assert_read_only: ReadOnlyGuard, tmp_path: Path) -> None:
    # The path need not exist: the guard must refuse before the OS reports ENOENT.
    with pytest.raises(ReadOnlyViolation):
        (tmp_path / "keep.txt").unlink()


def test_blocks_builtin_open_for_writing(assert_read_only: ReadOnlyGuard, tmp_path: Path) -> None:
    target = tmp_path / "out.txt"
    with pytest.raises(ReadOnlyViolation), builtins.open(target, "w", encoding="utf-8"):
        pass


def test_allows_read_mode_open(assert_read_only: ReadOnlyGuard) -> None:
    with builtins.open(__file__, encoding="utf-8") as handle:
        assert "read-only guard" in handle.read()


def test_allows_read_text(assert_read_only: ReadOnlyGuard) -> None:
    assert Path(__file__).read_text(encoding="utf-8")


def test_blocks_os_open_with_write_flags(assert_read_only: ReadOnlyGuard, tmp_path: Path) -> None:
    with pytest.raises(ReadOnlyViolation):
        os.open(tmp_path / "fd.txt", os.O_CREAT | os.O_WRONLY, 0o600)


def test_allows_os_open_read_only(assert_read_only: ReadOnlyGuard) -> None:
    descriptor = os.open(__file__, os.O_RDONLY)
    try:
        assert os.read(descriptor, 16)
    finally:
        os.close(descriptor)


def test_blocks_subprocess(assert_read_only: ReadOnlyGuard) -> None:
    with pytest.raises(ReadOnlyViolation, match=re.escape("subprocess.Popen")):
        subprocess.Popen([sys.executable, "-c", "pass"])


def test_blocks_os_system(assert_read_only: ReadOnlyGuard) -> None:
    with pytest.raises(ReadOnlyViolation, match=re.escape("os.system")):
        os.system("exit 0")  # noqa: S605, S607 - intercepted by the guard before any shell runs


def test_blocks_rename(assert_read_only: ReadOnlyGuard, tmp_path: Path) -> None:
    with pytest.raises(ReadOnlyViolation):
        os.rename(tmp_path / "a", tmp_path / "b")


def test_blocks_chmod(assert_read_only: ReadOnlyGuard, tmp_path: Path) -> None:
    with pytest.raises(ReadOnlyViolation):
        os.chmod(tmp_path, 0o700)


def test_stat_still_works(assert_read_only: ReadOnlyGuard) -> None:
    assert Path(__file__).stat().st_size > 0


def test_allows_explicit_output_file(tmp_path: Path) -> None:
    output = tmp_path / "sbom.json"
    with read_only_guard(allowed_writes=[output]) as guard:
        output.write_text("{}", encoding="utf-8")
        assert output.read_text(encoding="utf-8") == "{}"
    guard.assert_clean()


def test_protected_root_beats_allowlist(tmp_path: Path) -> None:
    output = tmp_path / "sbom.json"
    with (
        ReadOnlyGuard(allowed_writes=[tmp_path], protected_roots=[tmp_path]) as guard,
        pytest.raises(ReadOnlyViolation),
    ):
        output.write_text("{}", encoding="utf-8")
    assert guard.violations


def test_guard_restores_after_exit(tmp_path: Path) -> None:
    guard = ReadOnlyGuard()
    with guard:
        pass
    target = tmp_path / "after.txt"
    target.write_text("ok", encoding="utf-8")
    assert target.read_text(encoding="utf-8") == "ok"


def test_guard_restores_after_exception(tmp_path: Path) -> None:
    with pytest.raises(RuntimeError), ReadOnlyGuard() as guard:
        with pytest.raises(ReadOnlyViolation):
            (tmp_path / "x").write_text("no", encoding="utf-8")
        raise RuntimeError("boom")
    assert guard.violations
    (tmp_path / "y").write_text("fine", encoding="utf-8")


def test_nested_guards_are_refused() -> None:
    with (  # noqa: SIM117 - nesting is the behaviour under test
        ReadOnlyGuard(),
        pytest.raises(RuntimeError, match="cannot be nested"),
    ):
        with ReadOnlyGuard():
            pass


def test_assert_clean_reports_caught_violation(tmp_path: Path) -> None:
    guard = ReadOnlyGuard()
    with guard, pytest.raises(ReadOnlyViolation):
        (tmp_path / "x").write_text("no", encoding="utf-8")
    with pytest.raises(AssertionError, match="read-only guard blocked"):
        guard.assert_clean()


def test_guard_refuses_unknown_target_types(assert_read_only: ReadOnlyGuard) -> None:
    # An int file descriptor cannot be resolved to a path, so it must not be treated as allowed.
    assert not assert_read_only.allows(3)


@pytest.mark.parametrize(
    ("operation", "call"),
    [
        ("shutil.copy", lambda source, target: shutil.copy(source, target)),
        ("shutil.copy2", lambda source, target: shutil.copy2(source, target)),
        ("shutil.copyfile", lambda source, target: shutil.copyfile(source, target)),
        ("shutil.copytree", lambda source, target: shutil.copytree(source, target)),
        ("shutil.copymode", lambda source, target: shutil.copymode(source, target)),
        ("shutil.copystat", lambda source, target: shutil.copystat(source, target)),
    ],
)
def test_blocks_shutil_destination_writes(
    assert_read_only: ReadOnlyGuard,
    tmp_path: Path,
    operation: str,
    call: Callable[[str, Path], object],
) -> None:
    with pytest.raises(ReadOnlyViolation, match=re.escape(operation)):
        call(__file__, tmp_path / "written")

    assert assert_read_only.violations[-1].operation == operation


def test_blocks_shutil_move(assert_read_only: ReadOnlyGuard, tmp_path: Path) -> None:
    with pytest.raises(ReadOnlyViolation, match=re.escape("shutil.move")):
        shutil.move(tmp_path / "missing", tmp_path / "written")


def test_blocks_shutil_rmtree(assert_read_only: ReadOnlyGuard, tmp_path: Path) -> None:
    with pytest.raises(ReadOnlyViolation, match=re.escape("shutil.rmtree")):
        shutil.rmtree(tmp_path / "missing")


@pytest.mark.parametrize(
    ("operation", "call"),
    [
        ("tempfile.mkstemp", lambda directory: tempfile.mkstemp(dir=directory)),
        ("tempfile.mkdtemp", lambda directory: tempfile.mkdtemp(dir=directory)),
        (
            "tempfile.TemporaryFile",
            lambda directory: tempfile.TemporaryFile(dir=directory),  # noqa: SIM115
        ),
        (
            "tempfile.TemporaryDirectory",
            lambda directory: tempfile.TemporaryDirectory(dir=directory),
        ),
        (
            "tempfile.NamedTemporaryFile",
            lambda directory: tempfile.NamedTemporaryFile(dir=directory),  # noqa: SIM115
        ),
    ],
)
def test_blocks_tempfile_creation_inside_the_target(
    assert_read_only: ReadOnlyGuard,
    tmp_path: Path,
    operation: str,
    call: Callable[[Path], object],
) -> None:
    with pytest.raises(ReadOnlyViolation, match=re.escape(operation)):
        call(tmp_path / "scratch")

    assert assert_read_only.violations[-1].operation == operation


def test_blocks_tempfile_creation_in_the_default_directory(
    assert_read_only: ReadOnlyGuard,
) -> None:
    with pytest.raises(ReadOnlyViolation, match=re.escape("tempfile.mkstemp")):
        tempfile.mkstemp()


def test_allows_shutil_and_tempfile_inside_an_allowlisted_directory(tmp_path: Path) -> None:
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    source = allowed / "source.txt"
    source.write_text("synthetic payload", encoding="utf-8")
    removable = allowed / "removable"
    removable.mkdir()

    with read_only_guard(allowed_writes=[allowed]) as guard:
        shutil.copy(source, allowed / "copy.txt")
        shutil.copy2(source, allowed / "copy2.txt")
        shutil.copytree(allowed, allowed / "tree")
        shutil.move(source, allowed / "moved.txt")
        shutil.rmtree(removable)

        descriptor, created = tempfile.mkstemp(dir=allowed)
        os.close(descriptor)
        assert Path(created).read_text(encoding="utf-8") == ""

        with tempfile.TemporaryDirectory(dir=allowed) as scratch:
            Path(scratch, "file.txt").write_text("temporary", encoding="utf-8")

    guard.assert_clean()
    assert (allowed / "moved.txt").read_text(encoding="utf-8") == "synthetic payload"
    assert not removable.exists()
