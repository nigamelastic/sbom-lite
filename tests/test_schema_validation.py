"""Validate exporter output against the published CycloneDX 1.5 and SPDX 2.3 schemas.

These tests are the guard against spec drift: they run the real schemas, not a hand-written
subset, and they fail loudly when a document stops being valid. The vendored files and their
checksums are described in ``tests/schemas/published/README.md``.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from sbom_lite.exporters.cyclonedx import to_cyclonedx
from sbom_lite.exporters.spdx import to_spdx
from sbom_lite.models import Component, ScanStatus
from schema_support import assert_valid_cyclonedx, assert_valid_spdx

SCHEMA_DIR = Path(__file__).resolve().parent / "schemas" / "published"
FIXED_TIME = datetime(2026, 12, 11, 9, 30, 0, tzinfo=UTC)

COMPLETE = ScanStatus(complete=True, skipped=0, truncated=0, max_seconds=600)
INCOMPLETE = ScanStatus(
    complete=False,
    reason="scan time budget of 1s expired",
    skipped=3,
    truncated=1,
    max_seconds=1,
)


def test_sources_json_matches_the_vendored_bytes() -> None:
    sources = json.loads((SCHEMA_DIR / "SOURCES.json").read_text(encoding="utf-8"))

    assert sources["schemas"]
    for entry in sources["schemas"]:
        path = SCHEMA_DIR / entry["file"]
        assert path.is_file(), entry["file"]
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        assert digest == entry["sha256"], f"{entry['file']} does not match SOURCES.json"


def test_every_vendored_schema_is_listed_in_sources() -> None:
    sources = json.loads((SCHEMA_DIR / "SOURCES.json").read_text(encoding="utf-8"))
    listed = {entry["file"] for entry in sources["schemas"]}
    present = {path.name for path in SCHEMA_DIR.glob("*.json") if path.name != "SOURCES.json"}

    assert present == listed


@pytest.mark.parametrize("status", [None, COMPLETE, INCOMPLETE])
@pytest.mark.parametrize("timestamp", [None, FIXED_TIME])
def test_cyclonedx_output_matches_the_published_schema(
    sample_components: list[Component],
    status: ScanStatus | None,
    timestamp: datetime | None,
) -> None:
    assert_valid_cyclonedx(to_cyclonedx(sample_components, timestamp=timestamp, status=status))


@pytest.mark.parametrize("status", [None, COMPLETE, INCOMPLETE])
@pytest.mark.parametrize("timestamp", [None, FIXED_TIME])
def test_spdx_output_matches_the_published_schema(
    sample_components: list[Component],
    status: ScanStatus | None,
    timestamp: datetime | None,
) -> None:
    assert_valid_spdx(to_spdx(sample_components, timestamp=timestamp, status=status))


def test_cyclonedx_validation_rejects_a_missing_required_field(
    sample_components: list[Component],
) -> None:
    payload = to_cyclonedx(sample_components)
    del payload["bomFormat"]

    with pytest.raises(AssertionError, match="published schema"):
        assert_valid_cyclonedx(payload)


def test_cyclonedx_validation_rejects_an_unknown_component_type(
    sample_components: list[Component],
) -> None:
    payload = to_cyclonedx(sample_components)
    payload["components"][0]["type"] = "not-a-cyclonedx-type"

    with pytest.raises(AssertionError, match="published schema"):
        assert_valid_cyclonedx(payload)


def test_spdx_validation_rejects_a_missing_required_field(
    sample_components: list[Component],
) -> None:
    payload = to_spdx(sample_components)
    del payload["spdxVersion"]

    with pytest.raises(AssertionError, match="published schema"):
        assert_valid_spdx(payload)


def test_spdx_validation_rejects_an_invalid_checksum_algorithm(
    sample_components: list[Component],
) -> None:
    payload = to_spdx(sample_components)
    checksummed: dict[str, Any] = next(
        package for package in payload["packages"] if "checksums" in package
    )
    checksummed["checksums"][0]["algorithm"] = "NOT-A-CHECKSUM"

    with pytest.raises(AssertionError, match="published schema"):
        assert_valid_spdx(payload)


@pytest.mark.parametrize(
    "name",
    ["repo-scan.cdx.json", "gitea-28.4.0.cdx.json"],
)
def test_checked_in_example_scans_stay_valid_and_path_free(
    repo_root: Path,
    name: str,
) -> None:
    """Committed examples are real output; keep them schema-valid, path-free, and timestamp-free."""
    document = repo_root / "docs" / "examples" / name
    payload: dict[str, Any] = json.loads(document.read_text(encoding="utf-8"))

    assert_valid_cyclonedx(payload)

    text = json.dumps(payload)
    assert "/tmp/" not in text
    assert "/home/" not in text
    assert "timestamp" not in payload["metadata"]
    properties = {item["name"]: item["value"] for item in payload["metadata"]["properties"]}
    assert properties["sbom-lite:scan:complete"] == "true"
