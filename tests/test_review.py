"""Tests for the plain-language review parser."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sbom_lite.exporters.cyclonedx import render_cyclonedx
from sbom_lite.exporters.diff import SbomFormatError
from sbom_lite.exporters.spdx import render_spdx
from sbom_lite.models import Component, Evidence, Method
from sbom_lite.review import ReviewItem, load_review_items, render_review


def inferred() -> Component:
    return Component(
        name="synthetic-inferred",
        version="2.0",
        confidence=0.3,
        method=Method.INFERRED,
        evidence=[Evidence(type="file", path="opt/bin/app", offset=128)],
        notes="guessed from a version string in a binary",
    )


def confirmed() -> Component:
    return Component(
        name="synthetic-core",
        version="1.0.0",
        package_type="deb",
        confidence=0.9,
        method=Method.PACKAGE_DB,
        evidence=[Evidence(type="file", path="var/lib/dpkg/status", line=1)],
    )


def test_load_review_items_from_cyclonedx(tmp_path: Path) -> None:
    path = tmp_path / "bom.json"
    path.write_text(render_cyclonedx([confirmed(), inferred()]), encoding="utf-8")

    items = load_review_items(path)

    assert len(items) == 1
    item = items[0]
    assert item.name == "synthetic-inferred"
    assert item.confidence == pytest.approx(0.3)
    assert item.method == "inferred"
    assert item.evidence == ["file:opt/bin/app:@128"]
    assert item.notes == "guessed from a version string in a binary"


def test_load_review_items_from_spdx(tmp_path: Path) -> None:
    path = tmp_path / "sbom.spdx.json"
    path.write_text(render_spdx([confirmed(), inferred()]), encoding="utf-8")

    items = load_review_items(path)

    assert [item.name for item in items] == ["synthetic-inferred"]
    assert items[0].version == "2.0"
    assert items[0].confidence == pytest.approx(0.3)
    assert items[0].method == "inferred"


def test_spdx_package_without_comment_is_ignored(tmp_path: Path) -> None:
    path = tmp_path / "sbom.spdx.json"
    payload = render_spdx([confirmed()])
    # Remove the comment to simulate a third-party SPDX document.
    document = json.loads(payload)
    del document["packages"][0]["comment"]
    path.write_text(json.dumps(document), encoding="utf-8")

    assert load_review_items(path) == []


def test_malformed_confidence_is_reported_as_unknown(tmp_path: Path) -> None:
    path = tmp_path / "sbom.spdx.json"
    document = json.loads(render_spdx([confirmed()]))
    document["packages"][0]["comment"] = "confidence=abc; method=inferred; needs_review=true"
    path.write_text(json.dumps(document), encoding="utf-8")

    items = load_review_items(path)

    assert len(items) == 1
    assert items[0].confidence is None
    assert "confidence unknown" in render_review(items)


def test_review_renders_fallbacks_for_missing_detail() -> None:
    item = ReviewItem(
        name="synthetic-odd",
        version=None,
        confidence=None,
        method=None,
        notes=None,
        evidence=[],
    )

    rendered = render_review([item])

    assert "unknown version" in rendered
    assert "no plain-language note was recorded" in rendered
    assert "How to verify" in rendered


def test_review_items_are_sorted(tmp_path: Path) -> None:
    first = inferred()
    second = first.model_copy(update={"name": "another-inferred"})
    path = tmp_path / "bom.json"
    path.write_text(render_cyclonedx([first, second]), encoding="utf-8")

    assert [item.name for item in load_review_items(path)] == [
        "another-inferred",
        "synthetic-inferred",
    ]


def test_invalid_json_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "broken.json"
    path.write_text("{not json", encoding="utf-8")

    with pytest.raises(SbomFormatError, match="not valid JSON"):
        load_review_items(path)


def test_unrecognised_format_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "unknown.json"
    path.write_text('{"something": true}', encoding="utf-8")

    with pytest.raises(SbomFormatError, match="unrecognised"):
        load_review_items(path)
