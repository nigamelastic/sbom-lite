"""Tests for the component data contract and confidence rules."""

from __future__ import annotations

import re
from typing import Any

import pytest
from pydantic import ValidationError

from sbom_lite.models import (
    INFERRED_CONFIDENCE_CEILING,
    REVIEW_THRESHOLD,
    Component,
    Evidence,
    Method,
    build_purl,
    sort_components,
)


def file_evidence(path: str = "var/lib/dpkg/status", line: int = 1) -> Evidence:
    return Evidence(type="file", path=path, line=line)


def hash_evidence() -> Evidence:
    return Evidence(type="hash", algorithm="sha256", value="a" * 64)


def make_component(**overrides: Any) -> Component:
    fields: dict[str, Any] = {
        "name": "libexample",
        "version": "1.2.3",
        "confidence": 0.9,
        "method": Method.PACKAGE_DB,
        "evidence": [file_evidence()],
    }
    fields.update(overrides)
    return Component(**fields)


def test_minimal_component_builds_and_derives_purl() -> None:
    component = make_component()

    assert component.purl == "pkg:generic/libexample@1.2.3"
    assert component.needs_review is False
    assert component.method is Method.PACKAGE_DB
    assert component.signed is False


def test_component_to_dict_serialises_method_as_string() -> None:
    payload = make_component().to_dict()

    assert payload["method"] == "package_db"
    assert payload["confidence"] == pytest.approx(0.9)
    assert payload["evidence"][0]["type"] == "file"


def test_confidence_bounds_are_enforced() -> None:
    with pytest.raises(ValidationError):
        make_component(confidence=1.1)
    with pytest.raises(ValidationError):
        make_component(confidence=-0.01)


def test_unsigned_package_database_is_capped() -> None:
    with pytest.raises(ValidationError, match="unsigned package-database"):
        make_component(confidence=0.95)


def test_signed_package_database_may_reach_one() -> None:
    component = make_component(confidence=1.0, signed=True)

    assert component.confidence == 1.0
    assert component.needs_review is False


def test_confidence_one_requires_signed_package_database() -> None:
    with pytest.raises(ValidationError, match=re.escape("confidence 1.0 is reserved")):
        make_component(confidence=1.0, method=Method.HASH_INDEX, evidence=[hash_evidence()])


def test_low_confidence_forces_needs_review() -> None:
    component = make_component(confidence=0.69)
    assert component.needs_review is True

    at_threshold = make_component(confidence=REVIEW_THRESHOLD)
    assert at_threshold.needs_review is False


def test_explicit_needs_review_is_preserved() -> None:
    component = make_component(confidence=0.9, needs_review=True)
    assert component.needs_review is True


def test_inferred_component_needs_note_evidence_and_bounded_confidence() -> None:
    with pytest.raises(ValidationError, match="plain-language note"):
        make_component(
            confidence=0.5,
            method=Method.INFERRED,
            notes=None,
        )
    with pytest.raises(ValidationError, match="inferred components cannot exceed"):
        make_component(
            confidence=INFERRED_CONFIDENCE_CEILING + 0.01,
            method=Method.INFERRED,
            notes="guessed from a version string",
        )
    with pytest.raises(ValidationError, match="evidence pointer"):
        make_component(
            confidence=0.4,
            method=Method.INFERRED,
            notes="guessed",
            evidence=[],
        )

    accepted = make_component(
        confidence=INFERRED_CONFIDENCE_CEILING,
        method=Method.INFERRED,
        notes="guessed from a version string",
    )
    assert accepted.confidence < 1.0
    assert accepted.needs_review is False


def test_inferred_component_is_flagged_for_review_below_threshold() -> None:
    component = make_component(
        confidence=0.3,
        method=Method.INFERRED,
        notes="found a name-version string in a binary",
    )
    assert component.needs_review is True


def test_hash_index_requires_hash_evidence() -> None:
    with pytest.raises(ValidationError, match="hash evidence"):
        make_component(confidence=0.95, method=Method.HASH_INDEX)

    component = make_component(
        confidence=0.95,
        method=Method.HASH_INDEX,
        evidence=[hash_evidence(), file_evidence("opt/lib/libx.so")],
    )
    assert component.method is Method.HASH_INDEX


def test_every_component_needs_evidence() -> None:
    with pytest.raises(ValidationError, match="evidence pointer"):
        make_component(evidence=[])


def test_evidence_file_requires_path() -> None:
    with pytest.raises(ValidationError, match="requires a path"):
        Evidence(type="file")
    with pytest.raises(ValidationError, match="requires a path"):
        Evidence(type="manifest")


def test_hash_evidence_validates_algorithm_and_length() -> None:
    with pytest.raises(ValidationError, match="algorithm"):
        Evidence(type="hash", value="a" * 64)
    with pytest.raises(ValidationError, match="hexadecimal"):
        Evidence(type="hash", algorithm="sha256", value="xyz")
    with pytest.raises(ValidationError, match="hexadecimal"):
        Evidence(type="hash", algorithm="sha256", value="a" * 63)

    assert Evidence(type="hash", algorithm="sha1", value="b" * 40)


def test_evidence_rejects_negative_locations() -> None:
    with pytest.raises(ValidationError):
        Evidence(type="file", path="x", line=0)
    with pytest.raises(ValidationError):
        Evidence(type="file", path="x", offset=-1)


def test_evidence_redacts_its_path() -> None:
    evidence = Evidence(type="file", path="configs/token=abcdef")
    assert "abcdef" not in (evidence.path or "")


def test_notes_are_redacted() -> None:
    component = make_component(confidence=0.3, notes="found password=hunter2 in strings")
    assert component.notes is not None
    assert "hunter2" not in component.notes


def test_extra_fields_are_rejected() -> None:
    with pytest.raises(ValidationError):
        make_component(surprise="value")


def test_control_characters_in_identity_are_rejected() -> None:
    with pytest.raises(ValidationError):
        make_component(name="lib\nexample")
    with pytest.raises(ValidationError):
        make_component(version="1.2\t.3")


def test_blank_identity_is_rejected() -> None:
    with pytest.raises(ValidationError):
        make_component(name="   ")
    with pytest.raises(ValidationError):
        make_component(version="")


def test_license_is_stripped_and_emptied() -> None:
    assert make_component(license="  MIT  ").license == "MIT"
    assert make_component(license="   ").license is None


def test_explicit_purl_is_validated() -> None:
    component = make_component(purl="pkg:pypi/libexample@1.2.3")
    assert component.purl == "pkg:pypi/libexample@1.2.3"

    with pytest.raises(ValidationError, match="pkg:"):
        make_component(purl="libexample")
    with pytest.raises(ValidationError, match="whitespace"):
        make_component(purl="pkg:generic/lib example")


def test_unknown_package_type_is_rejected() -> None:
    with pytest.raises(ValidationError, match="unsupported package type"):
        make_component(package_type="maven")


@pytest.mark.parametrize(
    ("name", "version", "package_type", "expected"),
    [
        ("libexample", "1.2.3", "generic", "pkg:generic/libexample@1.2.3"),
        ("synthetic-alpha", "1.2.3", "brew", "pkg:brew/synthetic-alpha@1.2.3"),
        ("libexample", None, "generic", "pkg:generic/libexample"),
        ("My_Pkg.Name", "1.0", "pypi", "pkg:pypi/my-pkg-name@1.0"),
        ("@scope/pkg", "1.0.0", "npm", "pkg:npm/%40scope/pkg@1.0.0"),
        ("example.com/Mod", "v1.2.3", "golang", "pkg:golang/example.com/Mod@v1.2.3"),
        ("lib example", "1.0 beta", "generic", "pkg:generic/lib%20example@1.0%20beta"),
        ("lib/example", "1.0", "generic", "pkg:generic/lib%2Fexample@1.0"),
    ],
)
def test_build_purl(name: str, version: str | None, package_type: str, expected: str) -> None:
    assert build_purl(name, version, package_type) == expected


def test_build_purl_rejects_unknown_types_and_empty_names() -> None:
    with pytest.raises(ValueError, match="unsupported purl type"):
        build_purl("lib", "1.0", "maven")
    with pytest.raises(ValueError, match="empty name"):
        build_purl("   ")


def test_sort_components_is_deterministic() -> None:
    beta = make_component(name="Beta", version="1.0")
    alpha_2 = make_component(name="alpha", version="2.0")
    alpha_1 = make_component(name="alpha", version="1.0")

    ordered = sort_components([beta, alpha_2, alpha_1])

    assert [component.name for component in ordered] == ["alpha", "alpha", "Beta"]
    assert [component.version for component in ordered] == ["1.0", "2.0", "1.0"]


def test_dedupe_key_is_case_insensitive_for_names() -> None:
    assert (
        make_component(name="LibExample").dedupe_key == make_component(name="libexample").dedupe_key
    )
