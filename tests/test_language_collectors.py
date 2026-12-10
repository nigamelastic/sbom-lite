"""Tests for the pip, npm, gem, Cargo.lock, and Go collectors."""

from __future__ import annotations

from pathlib import Path

from sbom_lite.collectors.languages import collect_languages
from sbom_lite.models import Component, Method
from sbom_lite.safefs import Deadline
from sbom_lite.safety.read_guard import ReadOnlyGuard

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "languages"


def by_name(result_components: list[Component]) -> dict[str, Component]:
    return {component.name: component for component in result_components}


def test_collect_languages_finds_all_ecosystems(assert_read_only: ReadOnlyGuard) -> None:
    result = collect_languages(FIXTURES)

    counts: dict[str, int] = {}
    for component in result.components:
        counts[component.package_type] = counts.get(component.package_type, 0) + 1

    assert counts == {"pypi": 1, "npm": 2, "gem": 2, "cargo": 2, "golang": 5}
    assert len(result.components) == 12


def test_pip_metadata_is_parsed_with_evidence(assert_read_only: ReadOnlyGuard) -> None:
    result = collect_languages(FIXTURES)
    pip = by_name(result.components)["synthetic-pip"]

    assert pip.version == "1.2.3"
    assert pip.license == "MIT"
    assert pip.purl == "pkg:pypi/synthetic-pip@1.2.3"
    assert pip.method is Method.PACKAGE_DB
    assert pip.confidence == 0.9
    assert pip.evidence[0].type == "file"
    assert pip.evidence[0].path == ("pip/site-packages/synthetic_pip-1.2.3.dist-info/METADATA")
    assert pip.evidence[0].line == 2


def test_pip_metadata_without_version_is_reported(assert_read_only: ReadOnlyGuard) -> None:
    result = collect_languages(FIXTURES)

    assert "synthetic-broken-pip" not in by_name(result.components)
    assert any("pip metadata" in warning for warning in result.warnings)


def test_npm_handles_scoped_packages_and_license_objects(
    assert_read_only: ReadOnlyGuard,
) -> None:
    result = collect_languages(FIXTURES)
    components = by_name(result.components)

    scoped = components["@synthetic-scope/scoped"]
    assert scoped.version == "0.3.1"
    assert scoped.license == "ISC"
    assert scoped.purl == "pkg:npm/%40synthetic-scope/scoped@0.3.1"

    plain = components["synthetic-npm"]
    assert plain.version == "2.0.0"
    assert plain.license == "Apache-2.0"


def test_npm_ignores_project_manifest_and_reports_broken_json(
    assert_read_only: ReadOnlyGuard,
) -> None:
    result = collect_languages(FIXTURES)

    assert "synthetic-application" not in by_name(result.components)
    assert any("npm manifest is not valid JSON" in warning for warning in result.warnings)


def test_gemspecs_are_marked_inferred(assert_read_only: ReadOnlyGuard) -> None:
    result = collect_languages(FIXTURES)
    components = by_name(result.components)

    gem = components["synthetic-gem"]
    assert gem.version == "0.1.0"
    assert gem.license == "MIT"
    assert gem.method is Method.INFERRED
    assert gem.confidence == 0.6
    assert gem.notes is not None
    assert "not executed" in gem.notes
    assert gem.evidence[0].type == "manifest"

    constructed = components["synthetic-gem-weird"]
    assert constructed.version == "4.5.6"
    assert constructed.license == "BSD-3-Clause"


def test_cargo_lock_is_parsed(assert_read_only: ReadOnlyGuard) -> None:
    result = collect_languages(FIXTURES)
    components = by_name(result.components)

    package = components["synthetic-cargo"]
    assert package.version == "0.4.0"
    assert package.license == "BSD-3-Clause"
    assert package.purl == "pkg:cargo/synthetic-cargo@0.4.0"
    assert package.evidence[0].type == "manifest"

    dependency = components["synthetic-cargo-dep"]
    assert dependency.version == "1.1.1"
    assert dependency.license is None


def test_go_mod_requires_are_parsed_with_lines(assert_read_only: ReadOnlyGuard) -> None:
    result = collect_languages(FIXTURES)
    components = by_name(result.components)

    single = components["example.invalid/synthetic-single"]
    assert single.version == "v1.2.3"
    assert single.purl == "pkg:golang/example.invalid/synthetic-single@v1.2.3"
    assert single.evidence[0].path == "go/go.mod"
    assert single.evidence[0].line == 5

    block = components["example.invalid/synthetic-block"]
    assert block.evidence[0].line == 8
    indirect = components["example.invalid/synthetic-indirect"]
    assert indirect.version == "v2.1.0"
    assert indirect.evidence[0].line == 9

    # "replace" is not a dependency and must not produce a component.
    assert "local" not in components


def test_go_module_cache_is_decoded_and_deduplicated(
    assert_read_only: ReadOnlyGuard,
) -> None:
    result = collect_languages(FIXTURES)
    components = by_name(result.components)

    uppercase = components["example.invalid/Synthetic/Module"]
    assert uppercase.version == "v1.0.0"
    assert uppercase.method is Method.INFERRED
    assert uppercase.confidence == 0.6

    deduped = components["example.invalid/synthetic-single"]
    assert deduped.confidence == 0.9
    assert deduped.method is Method.PACKAGE_DB


def test_output_is_deterministic(assert_read_only: ReadOnlyGuard) -> None:
    first = collect_languages(FIXTURES)
    second = collect_languages(FIXTURES)

    assert [(component.name, component.version) for component in first.components] == [
        (component.name, component.version) for component in second.components
    ]
    assert first.components == sorted(first.components, key=lambda component: component.sort_key)


def test_missing_root_is_empty(assert_read_only: ReadOnlyGuard, tmp_path: Path) -> None:
    result = collect_languages(tmp_path / "missing")

    assert result.components == []
    assert result.warnings == []


class _ExpiredClock:
    def __init__(self) -> None:
        self.value = 0.0

    def __call__(self) -> float:
        self.value += 10.0
        return self.value


def test_budget_expiry_marks_language_collection_incomplete(
    assert_read_only: ReadOnlyGuard,
) -> None:
    result = collect_languages(FIXTURES, deadline=Deadline(1.0, clock=_ExpiredClock()))

    assert result.incomplete is True
    assert result.components == []
    assert any("time budget" in warning for warning in result.warnings)


def test_file_limit_marks_language_collection_incomplete(
    assert_read_only: ReadOnlyGuard,
) -> None:
    result = collect_languages(FIXTURES, max_files=1)

    assert result.incomplete is True
    assert result.incomplete_reason is not None
    assert "file limit" in result.incomplete_reason
