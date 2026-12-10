"""Tests for SBOM diffing."""

from __future__ import annotations

from pathlib import Path

import pytest

from sbom_lite.exporters.cyclonedx import render_cyclonedx
from sbom_lite.exporters.diff import (
    ChangedComponent,
    ComponentRef,
    DiffResult,
    SbomFormatError,
    diff_components,
    diff_files,
    load_components,
)
from sbom_lite.exporters.spdx import render_spdx
from sbom_lite.models import Component, Evidence, Method, ScanStatus


def component(name: str, version: str, package_type: str = "generic") -> Component:
    return Component(
        name=name,
        version=version,
        package_type=package_type,
        confidence=0.9,
        method=Method.PACKAGE_DB,
        evidence=[Evidence(type="file", path="var/lib/dpkg/status", line=1)],
    )


def reference(name: str, version: str, package_type: str = "generic") -> ComponentRef:
    return ComponentRef(name=name, version=version, package_type=package_type)


def test_diff_reports_added_removed_and_changed() -> None:
    previous = [reference("libalpha", "1.0"), reference("libbeta", "2.0")]
    current = [reference("libalpha", "1.1"), reference("libgamma", "3.0")]

    result = diff_components(previous, current)

    assert [item.name for item in result.added] == ["libgamma"]
    assert [item.name for item in result.removed] == ["libbeta"]
    assert result.changed == [
        ChangedComponent(before=reference("libalpha", "1.0"), after=reference("libalpha", "1.1"))
    ]
    assert result.counts == {"added": 1, "removed": 1, "changed": 1}
    assert result.summary() == "1 added, 1 removed, 1 changed."


def test_diff_is_empty_for_identical_input() -> None:
    components = [reference("libalpha", "1.0")]

    result = diff_components(components, list(components))

    assert result.is_empty()
    assert result.summary() == "No component changes."


def test_diff_identity_ignores_name_case_but_not_package_type() -> None:
    result = diff_components(
        [reference("LibAlpha", "1.0", "generic")],
        [reference("libalpha", "1.0", "pypi")],
    )

    assert [item.name for item in result.added] == ["libalpha"]
    assert [item.name for item in result.removed] == ["LibAlpha"]


def test_diff_output_is_sorted() -> None:
    previous = [reference("zlib", "1.0"), reference("alpha", "1.0")]
    current = [reference("middle", "1.0"), reference("beta", "1.0")]

    result = diff_components(previous, current)

    assert [item.name for item in result.added] == ["beta", "middle"]
    assert [item.name for item in result.removed] == ["alpha", "zlib"]


def test_diff_without_changes_is_not_mutated() -> None:
    result = DiffResult(added=[], removed=[], changed=[])

    assert result.counts == {"added": 0, "removed": 0, "changed": 0}


def test_load_components_from_cyclonedx(tmp_path: Path) -> None:
    path = tmp_path / "bom.json"
    path.write_text(
        render_cyclonedx([component("libalpha", "1.0"), component("@scope/pkg", "2.0", "npm")]),
        encoding="utf-8",
    )

    references = load_components(path)

    assert references == [
        reference("libalpha", "1.0", "generic"),
        reference("@scope/pkg", "2.0", "npm"),
    ]


def test_load_components_from_spdx(tmp_path: Path) -> None:
    path = tmp_path / "sbom.spdx.json"
    path.write_text(render_spdx([component("libalpha", "1.0")]), encoding="utf-8")

    references = load_components(path)

    assert references == [reference("libalpha", "1.0", "generic")]


def test_diff_files_round_trip(tmp_path: Path) -> None:
    before = tmp_path / "before.json"
    after = tmp_path / "after.json"
    before.write_text(render_cyclonedx([component("libalpha", "1.0")]), encoding="utf-8")
    after.write_text(
        render_cyclonedx([component("libalpha", "1.1"), component("libbeta", "2.0")]),
        encoding="utf-8",
    )

    result = diff_files(before, after)

    assert result.counts == {"added": 1, "removed": 0, "changed": 1}


def test_invalid_json_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "broken.json"
    path.write_text("{not json", encoding="utf-8")

    with pytest.raises(SbomFormatError, match="not valid JSON"):
        load_components(path)


@pytest.mark.parametrize("payload", ["[]", '{"something": "else"}'])
def test_unrecognised_documents_are_rejected(tmp_path: Path, payload: str) -> None:
    path = tmp_path / "unknown.json"
    path.write_text(payload, encoding="utf-8")

    with pytest.raises(SbomFormatError):
        load_components(path)


def test_diff_warns_when_a_cyclonedx_input_is_incomplete(tmp_path: Path) -> None:
    item = component("libalpha", "1.0")
    previous = tmp_path / "previous.json"
    current = tmp_path / "current.json"
    previous.write_text(
        render_cyclonedx(
            [item],
            status=ScanStatus(
                complete=False,
                reason="scan time budget of 1s expired",
                max_seconds=1,
            ),
        ),
        encoding="utf-8",
    )
    current.write_text(render_cyclonedx([item]), encoding="utf-8")

    result = diff_files(previous, current)

    assert result.warnings
    assert "previous SBOM is incomplete" in result.warnings[0]
    assert "scan time budget of 1s expired" in result.warnings[0]


def test_diff_warns_when_an_spdx_input_is_incomplete(tmp_path: Path) -> None:
    item = component("libalpha", "1.0")
    previous = tmp_path / "previous.json"
    current = tmp_path / "current.json"
    previous.write_text(render_spdx([item]), encoding="utf-8")
    current.write_text(
        render_spdx(
            [item],
            status=ScanStatus(
                complete=False,
                reason="scan file limit of 100000 reached",
            ),
        ),
        encoding="utf-8",
    )

    result = diff_files(previous, current)

    assert result.warnings
    assert "current SBOM is incomplete" in result.warnings[0]
    assert "scan file limit of 100000 reached" in result.warnings[0]


def test_diff_is_quiet_when_both_inputs_are_complete(tmp_path: Path) -> None:
    item = component("libalpha", "1.0")
    previous = tmp_path / "previous.json"
    current = tmp_path / "current.json"
    previous.write_text(
        render_cyclonedx([item], status=ScanStatus(complete=True, max_seconds=600)),
        encoding="utf-8",
    )
    current.write_text(
        render_cyclonedx([item], status=ScanStatus(complete=True, max_seconds=600)),
        encoding="utf-8",
    )

    result = diff_files(previous, current)

    assert result.warnings == []
