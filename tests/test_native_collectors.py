"""Tests for the Homebrew and Nix collectors.

Every test runs under the read-only guard. Fixtures are synthetic directories that mirror the
real layouts: ``opt/homebrew/Cellar/<name>/<version>`` and ``nix/store/<hash>-<name>-<version>``.
"""

from __future__ import annotations

from pathlib import Path

from sbom_lite.collectors.native import (
    collect_homebrew,
    collect_native,
    collect_nix,
)
from sbom_lite.models import Component, Method
from sbom_lite.safefs import Deadline
from sbom_lite.safety.read_guard import ReadOnlyGuard

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "native"
HOMEBREW = FIXTURES / "homebrew"
NIX = FIXTURES / "nix"


class _ExpiredClock:
    def __init__(self) -> None:
        self.value = 0.0

    def __call__(self) -> float:
        self.value += 10.0
        return self.value


def by_name(components: list[Component]) -> dict[str, Component]:
    return {component.name: component for component in components}


def test_collect_homebrew_reads_the_installation_receipt(
    assert_read_only: ReadOnlyGuard,
) -> None:
    result = collect_homebrew(HOMEBREW)

    alpha = by_name(result.components)["synthetic-alpha"]
    assert alpha.version == "1.2.3"
    assert alpha.package_type == "brew"
    assert alpha.purl == "pkg:brew/synthetic-alpha@1.2.3"
    assert alpha.method is Method.PACKAGE_DB
    assert alpha.confidence == 0.9
    assert alpha.signed is False
    assert alpha.evidence[0].path == (
        "opt/homebrew/Cellar/synthetic-alpha/1.2.3/INSTALL_RECEIPT.json"
    )
    assert alpha.evidence[0].line == 1


def test_collect_homebrew_falls_back_to_the_cellar_name(
    assert_read_only: ReadOnlyGuard,
) -> None:
    result = collect_homebrew(HOMEBREW)

    beta = by_name(result.components)["synthetic-beta"]
    assert beta.version == "2.0.0"
    assert beta.purl == "pkg:brew/synthetic-beta@2.0.0"
    assert beta.method is Method.INFERRED
    assert beta.confidence == 0.8
    assert beta.needs_review is False
    assert beta.notes
    assert beta.evidence[0].path == "opt/homebrew/Cellar/synthetic-beta/2.0.0"


def test_collect_homebrew_warns_about_a_malformed_receipt(
    assert_read_only: ReadOnlyGuard,
) -> None:
    result = collect_homebrew(HOMEBREW)

    broken = by_name(result.components)["synthetic-broken"]
    assert broken.method is Method.INFERRED
    assert broken.confidence == 0.8
    assert any("not valid JSON" in warning for warning in result.warnings)


def test_collect_homebrew_reads_every_known_prefix(
    assert_read_only: ReadOnlyGuard,
) -> None:
    result = collect_homebrew(HOMEBREW)

    legacy = by_name(result.components)["legacy-tool"]
    assert legacy.version == "0.5.0"
    assert legacy.purl == "pkg:brew/legacy-tool@0.5.0"
    assert legacy.evidence[0].path == "usr/local/Cellar/legacy-tool/0.5.0"

    assert sorted(component.name for component in result.components) == [
        "legacy-tool",
        "synthetic-alpha",
        "synthetic-beta",
        "synthetic-broken",
        "synthetic-list",
    ]


def test_collect_nix_parses_store_names(assert_read_only: ReadOnlyGuard) -> None:
    result = collect_nix(NIX)

    gamma = by_name(result.components)["synthetic-gamma"]
    assert gamma.version == "3.1.4"
    assert gamma.package_type == "generic"
    assert gamma.purl == "pkg:generic/synthetic-gamma@3.1.4?distro=nix"
    assert gamma.method is Method.INFERRED
    assert gamma.confidence == 0.8
    assert gamma.notes
    assert gamma.evidence[0].path == (
        "nix/store/00000000000000000000000000000000-synthetic-gamma-3.1.4"
    )


def test_collect_nix_handles_names_that_start_with_a_digit(
    assert_read_only: ReadOnlyGuard,
) -> None:
    result = collect_nix(NIX)

    seven_zip = by_name(result.components)["7zip"]
    assert seven_zip.version == "24.09"
    assert seven_zip.purl == "pkg:generic/7zip@24.09?distro=nix"


def test_collect_nix_skips_outputs_derivations_and_unversioned_paths(
    assert_read_only: ReadOnlyGuard,
) -> None:
    result = collect_nix(NIX)

    names = [component.name for component in result.components]
    assert names == ["7zip", "synthetic-gamma"]
    assert "synthetic-delta" not in names
    assert "synthetic-epsilon" not in names
    assert "synthetic-zeta" not in names
    assert "synthetic-eta" not in names


def test_collect_native_without_native_directories_is_empty(
    tmp_path: Path, assert_read_only: ReadOnlyGuard
) -> None:
    result = collect_native(tmp_path)

    assert result.components == []
    assert result.warnings == []
    assert result.incomplete is False


def test_collect_native_stops_at_the_deadline(assert_read_only: ReadOnlyGuard) -> None:
    result = collect_native(HOMEBREW, deadline=Deadline(1.0, clock=_ExpiredClock()))

    assert result.incomplete is True
    assert result.components == []
    assert any("time budget" in warning for warning in result.warnings)


def test_collect_homebrew_warns_when_the_receipt_is_not_an_object(
    assert_read_only: ReadOnlyGuard,
) -> None:
    result = collect_homebrew(HOMEBREW)

    listed = by_name(result.components)["synthetic-list"]
    assert listed.method is Method.INFERRED
    assert listed.confidence == 0.8
    assert any("not a JSON object" in warning for warning in result.warnings)
