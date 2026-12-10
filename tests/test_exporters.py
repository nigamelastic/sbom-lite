"""Tests for the CycloneDX 1.5 and SPDX 2.3 exporters."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import jsonschema

from sbom_lite.exporters.cyclonedx import render_cyclonedx, to_cyclonedx
from sbom_lite.exporters.diff import load_components
from sbom_lite.exporters.spdx import render_spdx, to_spdx
from sbom_lite.models import Component, ScanStatus

FIXED_TIME = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)


def validate(payload: dict[str, Any], schema_dir: Path, name: str) -> None:
    schema = json.loads((schema_dir / name).read_text(encoding="utf-8"))
    jsonschema.validate(instance=payload, schema=schema)


def property_map(component: dict[str, Any]) -> dict[str, str]:
    return {entry["name"]: entry["value"] for entry in component["properties"]}


# ---------------------------------------------------------------------------
# CycloneDX
# ---------------------------------------------------------------------------


def test_cyclonedx_matches_minimal_schema(
    sample_components: list[Component], schema_dir: Path
) -> None:
    payload = to_cyclonedx(sample_components)

    validate(payload, schema_dir, "cyclonedx-1.5-minimal.json")
    assert payload["bomFormat"] == "CycloneDX"
    assert payload["specVersion"] == "1.5"
    assert payload["version"] == 1


def test_cyclonedx_is_sorted_and_keeps_identity(
    sample_components: list[Component], schema_dir: Path
) -> None:
    payload = to_cyclonedx(sample_components)

    names = [component["name"] for component in payload["components"]]
    assert names == ["libsynthetic-alpha", "synthetic-inferred", "synthetic-unlicensed"]
    assert payload["components"][0]["purl"] == "pkg:generic/libsynthetic-alpha@0.1.0"


def test_cyclonedx_exposes_confidence_and_evidence(
    sample_components: list[Component],
) -> None:
    payload = to_cyclonedx(sample_components)
    inferred = next(
        component
        for component in payload["components"]
        if component["name"] == "synthetic-inferred"
    )

    properties = property_map(inferred)
    assert properties["sbom-lite:confidence"] == "0.3"
    assert properties["sbom-lite:method"] == "inferred"
    assert properties["sbom-lite:needs_review"] == "true"
    assert properties["sbom-lite:notes"] == "guessed from a version string in a binary"
    assert properties["sbom-lite:evidence"] == "file:opt/bin/app:@128"


def test_cyclonedx_hashes_and_licences(sample_components: list[Component]) -> None:
    payload = to_cyclonedx(sample_components)
    components = {component["name"]: component for component in payload["components"]}

    alpha = components["libsynthetic-alpha"]
    assert alpha["hashes"] == [{"alg": "SHA-256", "content": "a" * 64}]
    assert alpha["licenses"] == [{"license": {"id": "MIT"}}]

    inferred = components["synthetic-inferred"]
    assert "hashes" not in inferred
    assert inferred["licenses"] == [{"license": {"name": "Synthetic Custom License"}}]

    assert "licenses" not in components["synthetic-unlicensed"]


def test_cyclonedx_timestamps_are_optional(sample_components: list[Component]) -> None:
    without = to_cyclonedx(sample_components)
    with_time = to_cyclonedx(sample_components, timestamp=FIXED_TIME)

    assert "timestamp" not in without["metadata"]
    assert with_time["metadata"]["timestamp"] == "2026-12-08T12:00:00Z"


def test_cyclonedx_naive_timestamp_is_treated_as_utc(
    sample_components: list[Component],
) -> None:
    payload = to_cyclonedx(sample_components, timestamp=datetime(2026, 12, 8, 12, 0, 0))

    assert payload["metadata"]["timestamp"] == "2026-12-08T12:00:00Z"


def test_cyclonedx_render_is_deterministic(sample_components: list[Component]) -> None:
    first = render_cyclonedx(sample_components)
    second = render_cyclonedx(sample_components)

    assert first == second
    assert first.endswith("\n")
    assert json.loads(first)["specVersion"] == "1.5"


def test_cyclonedx_round_trips_through_loader(
    sample_components: list[Component], tmp_path: Path
) -> None:
    path = tmp_path / "bom.json"
    path.write_text(render_cyclonedx(sample_components), encoding="utf-8")

    references = load_components(path)

    assert [reference.name for reference in references] == [
        "libsynthetic-alpha",
        "synthetic-inferred",
        "synthetic-unlicensed",
    ]
    assert references[0].package_type == "generic"


# ---------------------------------------------------------------------------
# SPDX
# ---------------------------------------------------------------------------


def test_spdx_matches_minimal_schema(sample_components: list[Component], schema_dir: Path) -> None:
    payload = to_spdx(sample_components)

    validate(payload, schema_dir, "spdx-2.3-minimal.json")
    assert payload["spdxVersion"] == "SPDX-2.3"
    assert payload["dataLicense"] == "CC0-1.0"
    assert payload["SPDXID"] == "SPDXRef-DOCUMENT"


def test_spdx_namespace_is_deterministic_and_content_derived(
    sample_components: list[Component],
) -> None:
    first = to_spdx(sample_components)
    second = to_spdx(sample_components)

    assert first["documentNamespace"] == second["documentNamespace"]
    assert first["documentNamespace"].startswith("https://sbom-lite.invalid/spdx/")

    # A different component list must produce a different namespace.
    changed = to_spdx(sample_components[:2])
    assert changed["documentNamespace"] != first["documentNamespace"]


def test_spdx_packages_have_stable_identifiers_and_relationships(
    sample_components: list[Component],
) -> None:
    payload = to_spdx(sample_components)

    identifiers = [package["SPDXID"] for package in payload["packages"]]
    assert identifiers == [
        "SPDXRef-Package-0000",
        "SPDXRef-Package-0001",
        "SPDXRef-Package-0002",
    ]
    assert [relationship["relatedSpdxElement"] for relationship in payload["relationships"]] == (
        identifiers
    )
    assert all(
        relationship["relationshipType"] == "DESCRIBES" for relationship in payload["relationships"]
    )


def test_spdx_does_not_invent_licences(sample_components: list[Component]) -> None:
    payload = to_spdx(sample_components)
    packages = {package["name"]: package for package in payload["packages"]}

    assert packages["libsynthetic-alpha"]["licenseConcluded"] == "MIT"
    assert packages["libsynthetic-alpha"]["licenseDeclared"] == "MIT"
    assert packages["synthetic-unlicensed"]["licenseConcluded"] == "NOASSERTION"
    assert packages["synthetic-unlicensed"]["licenseDeclared"] == "NOASSERTION"


def test_spdx_checksums_and_evidence_comment(sample_components: list[Component]) -> None:
    payload = to_spdx(sample_components)
    packages = {package["name"]: package for package in payload["packages"]}

    assert packages["libsynthetic-alpha"]["checksums"] == [
        {"algorithm": "SHA256", "checksumValue": "a" * 64}
    ]
    comment = packages["synthetic-inferred"]["comment"]
    assert "confidence=0.3" in comment
    assert "method=inferred" in comment
    assert "needs_review=true" in comment
    assert "guessed from a version string" in comment


def test_spdx_timestamps_are_optional_and_honest(
    sample_components: list[Component],
) -> None:
    without = to_spdx(sample_components)
    with_time = to_spdx(sample_components, timestamp=FIXED_TIME)

    assert without["creationInfo"]["created"] == "1970-01-01T00:00:00Z"
    assert "fixed epoch" in without["creationInfo"]["comment"]
    assert with_time["creationInfo"]["created"] == "2026-12-08T12:00:00Z"


def test_spdx_render_is_deterministic(sample_components: list[Component]) -> None:
    first = render_spdx(sample_components)
    second = render_spdx(sample_components)

    assert first == second
    assert first.endswith("\n")
    assert json.loads(first)["spdxVersion"] == "SPDX-2.3"


def test_spdx_round_trips_through_loader(
    sample_components: list[Component], tmp_path: Path
) -> None:
    path = tmp_path / "sbom.spdx.json"
    path.write_text(render_spdx(sample_components), encoding="utf-8")

    references = load_components(path)

    assert [reference.name for reference in references] == [
        "libsynthetic-alpha",
        "synthetic-inferred",
        "synthetic-unlicensed",
    ]
    assert references[1].version == "2.0"


def test_empty_component_lists_are_allowed(schema_dir: Path) -> None:
    empty: list[Component] = []
    cyclonedx = to_cyclonedx(empty)
    spdx = to_spdx(empty)

    validate(cyclonedx, schema_dir, "cyclonedx-1.5-minimal.json")
    validate(spdx, schema_dir, "spdx-2.3-minimal.json")
    assert cyclonedx["components"] == []
    assert spdx["packages"] == []


# ---------------------------------------------------------------------------
# Scan completeness
# ---------------------------------------------------------------------------


def test_cyclonedx_records_an_incomplete_scan(
    sample_components: list[Component], schema_dir: Path
) -> None:
    status = ScanStatus(
        complete=False,
        reason="scan time budget of 1s expired",
        skipped=2,
        truncated=1,
        max_seconds=1,
    )

    payload = to_cyclonedx(sample_components, status=status)

    validate(payload, schema_dir, "cyclonedx-1.5-minimal.json")
    properties = {entry["name"]: entry["value"] for entry in payload["metadata"]["properties"]}
    assert properties["sbom-lite:scan:complete"] == "false"
    assert properties["sbom-lite:scan:reason"] == "scan time budget of 1s expired"
    assert properties["sbom-lite:scan:skipped"] == "2"
    assert properties["sbom-lite:scan:truncated"] == "1"
    assert properties["sbom-lite:scan:max_seconds"] == "1"


def test_cyclonedx_records_a_complete_scan(sample_components: list[Component]) -> None:
    status = ScanStatus(complete=True, skipped=0, truncated=0, max_seconds=600)

    payload = to_cyclonedx(sample_components, status=status)

    properties = {entry["name"]: entry["value"] for entry in payload["metadata"]["properties"]}
    assert properties["sbom-lite:scan:complete"] == "true"
    assert "sbom-lite:scan:reason" not in properties


def test_cyclonedx_without_status_keeps_metadata_minimal(
    sample_components: list[Component],
) -> None:
    payload = to_cyclonedx(sample_components)

    assert "properties" not in payload["metadata"]


def test_spdx_records_an_incomplete_scan(
    sample_components: list[Component], schema_dir: Path
) -> None:
    status = ScanStatus(
        complete=False,
        reason="scan file limit of 100000 reached",
        skipped=4,
        truncated=0,
        max_seconds=600,
    )

    payload = to_spdx(sample_components, status=status)

    validate(payload, schema_dir, "spdx-2.3-minimal.json")
    comment = payload["creationInfo"]["comment"]
    assert "Scan status: INCOMPLETE" in comment
    assert "scan file limit of 100000 reached" in comment
    assert "Paths skipped: 4." in comment
    assert "Time budget: 600s." in comment


def test_spdx_records_a_complete_scan(sample_components: list[Component]) -> None:
    payload = to_spdx(sample_components, status=ScanStatus(complete=True, max_seconds=600))

    comment = payload["creationInfo"]["comment"]
    assert "Scan status: complete." in comment
    assert "Paths skipped: 0." in comment


def test_spdx_namespace_distinguishes_incomplete_scans(
    sample_components: list[Component],
) -> None:
    complete = to_spdx(sample_components, status=ScanStatus(complete=True, max_seconds=600))
    incomplete = to_spdx(
        sample_components,
        status=ScanStatus(complete=False, reason="scan time budget of 1s expired"),
    )

    assert complete["documentNamespace"] != incomplete["documentNamespace"]
