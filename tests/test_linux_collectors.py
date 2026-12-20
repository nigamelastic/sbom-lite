"""Tests for the dpkg, rpm, and apk collectors.

Every test that touches a fixture runs under the read-only guard. The binary rpmdb fixture is a
small binary file committed on purpose so the "skip, never misread" behaviour is covered.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from sbom_lite.collectors.linux import (
    collect_apk,
    collect_dpkg,
    collect_linux,
    collect_rpm,
)
from sbom_lite.models import Method
from sbom_lite.safefs import Deadline
from sbom_lite.safety.read_guard import ReadOnlyGuard

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "linux"


def test_collect_dpkg_reads_installed_packages(assert_read_only: ReadOnlyGuard) -> None:
    result = collect_dpkg(FIXTURES / "dpkg")

    names = [component.name for component in result.components]
    assert names == ["synthetic-core", "synthetic-lib", "synthetic-tools"]
    assert "synthetic-removed" not in names

    core = next(component for component in result.components if component.name == "synthetic-core")
    assert core.version == "1.4.2"
    assert core.license == "MIT"
    assert core.confidence == 0.9
    assert core.method is Method.PACKAGE_DB
    assert core.signed is False
    assert core.purl == "pkg:deb/synthetic-core@1.4.2"
    assert core.evidence[0].type == "file"
    assert core.evidence[0].path == "var/lib/dpkg/status"
    assert core.evidence[0].line == 1


def test_collect_dpkg_reports_missing_licence_honestly(assert_read_only: ReadOnlyGuard) -> None:
    result = collect_dpkg(FIXTURES / "dpkg")
    tools = next(
        component for component in result.components if component.name == "synthetic-tools"
    )

    assert tools.license is None


def test_collect_dpkg_signed_raises_confidence(assert_read_only: ReadOnlyGuard) -> None:
    result = collect_dpkg(FIXTURES / "dpkg", signed=True)

    assert result.components
    assert all(component.confidence == 1.0 for component in result.components)
    assert all(component.signed for component in result.components)


def test_collect_dpkg_missing_database_is_empty(
    assert_read_only: ReadOnlyGuard, tmp_path: Path
) -> None:
    result = collect_dpkg(tmp_path)

    assert result.components == []
    assert result.warnings == []


def test_collect_rpm_parses_text_export(assert_read_only: ReadOnlyGuard) -> None:
    result = collect_rpm(FIXTURES / "rpm")

    by_name = {component.name: component for component in result.components}
    assert set(by_name) == {"synthetic-rpm-core", "synthetic-rpm-lib", "synthetic-rpm-doc"}
    assert by_name["synthetic-rpm-core"].version == "1.2.3-1"
    assert by_name["synthetic-rpm-lib"].purl == "pkg:rpm/synthetic-rpm-lib@4.5.6-2"
    assert by_name["synthetic-rpm-core"].evidence[0].line == 2
    assert result.warnings == []


def test_collect_rpm_skips_binary_database(assert_read_only: ReadOnlyGuard) -> None:
    result = collect_rpm(FIXTURES / "rpm-binary")

    assert result.components == []
    assert any("binary rpm database" in warning for warning in result.warnings)


@pytest.mark.parametrize(
    "relative",
    ["var/lib/rpm/Packages.db", "usr/lib/sysimage/rpm/Packages.db"],
)
def test_collect_rpm_reports_ndb_database(tmp_path: Path, relative: str) -> None:
    database = tmp_path / relative
    database.parent.mkdir(parents=True)
    database.write_bytes(b"\x00synthetic NDB database")

    with ReadOnlyGuard():
        result = collect_rpm(tmp_path)

    assert result.components == []
    assert any("NDB rpm database" in warning for warning in result.warnings)


def test_collect_apk_parses_installed_database(assert_read_only: ReadOnlyGuard) -> None:
    result = collect_apk(FIXTURES / "apk")

    assert [component.name for component in result.components] == [
        "synthetic-apk-core",
        "synthetic-apk-extra",
    ]
    core = result.components[0]
    assert core.version == "1.0.0-r0"
    assert core.license == "MIT"
    assert core.purl == "pkg:apk/synthetic-apk-core@1.0.0-r0"
    assert core.evidence[0].path == "lib/apk/db/installed"
    assert core.evidence[0].line == 2


def test_collect_linux_merges_all_sources(assert_read_only: ReadOnlyGuard) -> None:
    result = collect_linux(FIXTURES / "combined")

    assert len(result.components) == 8
    assert [component.name for component in result.components] == sorted(
        component.name for component in result.components
    )
    assert {component.package_type for component in result.components} == {"deb", "rpm", "apk"}


def test_collect_linux_missing_root_is_empty(
    assert_read_only: ReadOnlyGuard, tmp_path: Path
) -> None:
    result = collect_linux(tmp_path / "does-not-exist")

    assert result.components == []


class _ExpiredClock:
    def __init__(self) -> None:
        self.value = 0.0

    def __call__(self) -> float:
        self.value += 10.0
        return self.value


def test_budget_expiry_marks_linux_collection_incomplete(
    assert_read_only: ReadOnlyGuard,
) -> None:
    result = collect_linux(FIXTURES / "combined", deadline=Deadline(1.0, clock=_ExpiredClock()))

    assert result.incomplete is True
    assert result.components == []
    assert any("time budget" in warning for warning in result.warnings)
