"""Tests for the pre-unpacked container layer reader."""

from __future__ import annotations

from pathlib import Path

from sbom_lite.collectors.container import collect_container
from sbom_lite.models import Component
from sbom_lite.safefs import Deadline
from sbom_lite.safety.read_guard import ReadOnlyGuard

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "container"
LAYER1 = FIXTURES / "layer1"
LAYER2 = FIXTURES / "layer2"


def by_name(components: list[Component]) -> dict[str, Component]:
    return {component.name: component for component in components}


def test_later_layer_wins_for_a_replaced_database(
    assert_read_only: ReadOnlyGuard,
) -> None:
    result = collect_container([LAYER1, LAYER2])
    components = by_name(result.components)

    assert components["synthetic-container-a"].version == "2.0.0"
    assert components["synthetic-container-b"].version == "3.0.0"
    assert "synthetic-container-stale" not in components
    assert components["synthetic-container-a"].evidence[0].path == "var/lib/dpkg/status"
    assert components["synthetic-container-a"].package_type == "deb"


def test_opaque_whiteout_hides_lower_language_metadata(
    assert_read_only: ReadOnlyGuard,
) -> None:
    result = collect_container([LAYER1, LAYER2])
    components = by_name(result.components)

    assert "example.invalid/current-dependency" in components
    assert "example.invalid/old-dependency" not in components


def test_layer_order_is_significant(assert_read_only: ReadOnlyGuard) -> None:
    result = collect_container([LAYER2, LAYER1])
    components = by_name(result.components)

    assert components["synthetic-container-a"].version == "1.0.0"
    assert components["synthetic-container-stale"].version == "0.1.0"
    assert components["example.invalid/old-dependency"].version == "v1.0.0"
    assert "synthetic-container-b" not in components


def test_missing_layer_is_reported(assert_read_only: ReadOnlyGuard, tmp_path: Path) -> None:
    result = collect_container([LAYER1, tmp_path / "missing"])

    assert any("not a readable directory" in warning for warning in result.warnings)
    assert "synthetic-container-stale" in by_name(result.components)


def test_no_layers_is_reported(assert_read_only: ReadOnlyGuard) -> None:
    result = collect_container([])

    assert result.components == []
    assert any("no container layers" in warning for warning in result.warnings)


def test_output_is_deterministic(assert_read_only: ReadOnlyGuard) -> None:
    first = collect_container([LAYER1, LAYER2])
    second = collect_container([LAYER1, LAYER2])

    assert first.components == second.components


class _ExpiredClock:
    def __init__(self) -> None:
        self.value = 0.0

    def __call__(self) -> float:
        self.value += 10.0
        return self.value


def test_budget_expiry_marks_container_collection_incomplete(
    assert_read_only: ReadOnlyGuard,
) -> None:
    result = collect_container([LAYER1, LAYER2], deadline=Deadline(1.0, clock=_ExpiredClock()))

    assert result.incomplete is True
    assert result.components == []
    assert any("time budget" in warning for warning in result.warnings)


def test_file_limit_marks_container_collection_incomplete(
    assert_read_only: ReadOnlyGuard,
) -> None:
    result = collect_container([LAYER1], max_files=1)

    assert result.incomplete is True
    assert result.incomplete_reason is not None
    assert "file limit" in result.incomplete_reason
    assert result.components == []
