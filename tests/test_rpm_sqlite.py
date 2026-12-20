"""Tests for the sqlite rpmdb reader.

The fixture is generated in the test: a minimal `Packages` table holds real RPM header blobs.
Collection runs under the read-only guard, and the database directory is compared before and after
to prove that immutable read-only access leaves no WAL, SHM, or journal behind.
"""

from __future__ import annotations

import sqlite3
import struct
from pathlib import Path

import pytest

import sbom_lite.collectors.linux as linux_module
from sbom_lite.collectors.linux import collect_rpm
from sbom_lite.models import Method
from sbom_lite.safefs import Deadline
from sbom_lite.safety.read_guard import ReadOnlyGuard

RPMDB = Path("var/lib/rpm/rpmdb.sqlite")


def _rpm_header(
    name: str,
    version: str,
    release: str,
    license_text: str | None = None,
) -> bytes:
    entries: list[tuple[int, int, bytes]] = [
        (1000, 6, name.encode()),
        (1001, 6, version.encode()),
        (1002, 6, release.encode()),
    ]
    if license_text is not None:
        entries.append((1014, 6, license_text.encode()))

    data = bytearray()
    index = bytearray()
    for tag, kind, value in entries:
        offset = len(data)
        data.extend(value + b"\x00")
        index.extend(struct.pack(">IIII", tag, kind, offset, 1))
    return struct.pack(">II", len(entries), len(data)) + bytes(index) + bytes(data)


def _write_rpmdb(
    root: Path,
    packages: list[tuple[str, str, str, str | None]],
    *,
    relative: Path = RPMDB,
) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    try:
        connection.execute(
            "CREATE TABLE Packages (hnum INTEGER PRIMARY KEY AUTOINCREMENT, blob BLOB NOT NULL)"
        )
        for package in packages:
            connection.execute(
                "INSERT INTO Packages (blob) VALUES (?)",
                (_rpm_header(*package),),
            )
        connection.commit()
    finally:
        connection.close()
    return path


def _rpmdir_snapshot(path: Path) -> dict[str, tuple[int, int]]:
    return {
        entry.name: (entry.stat().st_size, entry.stat().st_mtime_ns)
        for entry in path.parent.iterdir()
    }


def test_collects_packages_from_sqlite_rpmdb(tmp_path: Path) -> None:
    _write_rpmdb(
        tmp_path,
        [
            ("synthetic-rpm-core", "1.2.3", "1.el9", "MIT"),
            ("synthetic-rpm-lib", "4.5.6", "2.el9", None),
        ],
    )

    with ReadOnlyGuard():
        result = collect_rpm(tmp_path)

    by_name = {component.name: component for component in result.components}
    assert set(by_name) == {"synthetic-rpm-core", "synthetic-rpm-lib"}
    core = by_name["synthetic-rpm-core"]
    assert core.version == "1.2.3-1.el9"
    assert core.purl == "pkg:rpm/synthetic-rpm-core@1.2.3-1.el9"
    assert core.license == "MIT"
    assert core.method is Method.PACKAGE_DB
    assert core.confidence == 0.9
    assert core.evidence[0].path == RPMDB.as_posix()
    assert core.evidence[0].line is None
    assert by_name["synthetic-rpm-lib"].license is None
    assert result.warnings == []


def test_sqlite_read_is_immutable_and_leaves_no_side_files(tmp_path: Path) -> None:
    _write_rpmdb(tmp_path, [("synthetic-rpm-core", "1.0", "1")])
    before = _rpmdir_snapshot(tmp_path / RPMDB)

    with ReadOnlyGuard():
        collect_rpm(tmp_path)

    after = _rpmdir_snapshot(tmp_path / RPMDB)
    assert after == before
    assert set(after) == {RPMDB.name}


def test_sqlite_rpmdb_wins_over_ndb_and_suppresses_unsupported_warning(tmp_path: Path) -> None:
    _write_rpmdb(tmp_path, [("synthetic-rpm-core", "1.0", "1")])
    ndb = tmp_path / "var/lib/rpm/Packages.db"
    ndb.write_bytes(b"\x00synthetic NDB database")

    result = collect_rpm(tmp_path)

    assert [component.name for component in result.components] == ["synthetic-rpm-core"]
    assert not any("NDB rpm database" in warning for warning in result.warnings)


def test_usr_lib_sysimage_location_is_read(tmp_path: Path) -> None:
    _write_rpmdb(
        tmp_path,
        [("synthetic-sysimage", "2.0", "3")],
        relative=Path("usr/lib/sysimage/rpm/rpmdb.sqlite"),
    )

    result = collect_rpm(tmp_path)

    assert [component.name for component in result.components] == ["synthetic-sysimage"]


def test_package_cap_marks_the_result_truncated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(linux_module, "_RPM_MAX_PACKAGES", 2)
    _write_rpmdb(
        tmp_path,
        [
            ("synthetic-one", "1", "1"),
            ("synthetic-two", "2", "1"),
            ("synthetic-three", "3", "1"),
        ],
    )

    result = collect_rpm(tmp_path)

    assert len(result.components) == 2
    assert result.truncated == [RPMDB.as_posix()]
    assert any("more than 2 packages" in warning for warning in result.warnings)


def test_long_license_expression_is_omitted_with_a_warning(tmp_path: Path) -> None:
    _write_rpmdb(
        tmp_path,
        [("synthetic-long-license", "1.0", "1", "A" * 300)],
    )

    result = collect_rpm(tmp_path)

    component = result.components[0]
    assert component.license is None
    assert any("longer than 256 characters" in warning for warning in result.warnings)


def test_malformed_header_is_reported_not_read_as_text(tmp_path: Path) -> None:
    path = _write_rpmdb(tmp_path, [])
    connection = sqlite3.connect(path)
    try:
        connection.execute("INSERT INTO Packages (blob) VALUES (?)", (b"not an rpm header",))
        connection.commit()
    finally:
        connection.close()

    result = collect_rpm(tmp_path)

    assert result.components == []
    assert any("could not be parsed" in warning for warning in result.warnings)


def test_deadline_marks_the_result_incomplete(tmp_path: Path) -> None:
    _write_rpmdb(tmp_path, [("synthetic-rpm-core", "1.0", "1")])
    ticks = iter((0.0, 10.0))

    def clock() -> float:
        return next(ticks, 10.0)

    result = collect_rpm(tmp_path, deadline=Deadline(1.0, clock=clock))

    assert result.incomplete is True
    assert result.incomplete_reason is not None
    assert "expired" in result.incomplete_reason
