"""Shared building blocks for collectors.

Collectors observe a tree and produce :class:`~sbom_lite.models.Component` values for sources they
can confirm (a package database or a signed manifest). Anything inferred is *not* produced here;
that is the job of :mod:`sbom_lite.identifiers`.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from sbom_lite.models import Component, Evidence, Method, sort_components
from sbom_lite.safefs import SkippedFile, relative_posix

CONFIDENCE_SIGNED = 1.0
CONFIDENCE_UNSIGNED = 0.9


@dataclass(slots=True)
class CollectorResult:
    """Components from one source, plus an honest record of what was skipped or truncated."""

    source: str
    components: list[Component] = field(default_factory=list)
    skipped: list[SkippedFile] = field(default_factory=list)
    truncated: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    incomplete: bool = False
    incomplete_reason: str | None = None

    def extend(self, other: CollectorResult) -> None:
        self.components.extend(other.components)
        self.skipped.extend(other.skipped)
        self.truncated.extend(other.truncated)
        self.warnings.extend(other.warnings)
        if other.incomplete and not self.incomplete:
            self.incomplete = True
            self.incomplete_reason = other.incomplete_reason

    def mark_incomplete(self, reason: str) -> None:
        """Record why the scan stopped early, once, with an honest warning."""
        if self.incomplete:
            return
        self.incomplete = True
        self.incomplete_reason = reason
        self.warnings.append(f"scan stopped early ({reason}); results are incomplete")


def file_evidence(
    root: Path,
    path: Path,
    *,
    line: int | None = None,
    offset: int | None = None,
) -> Evidence:
    """Build a file evidence pointer relative to the scan root."""
    return Evidence(
        type="file",
        path=relative_posix(root.resolve(strict=False), path),
        line=line,
        offset=offset,
    )


def package_db_component(
    *,
    name: str,
    version: str,
    package_type: str,
    root: Path,
    path: Path,
    line: int | None,
    signed: bool,
    license: str | None = None,
) -> Component:
    """Build a component confirmed by a package database entry.

    ``signed`` is a caller assertion that the database was verified out of band. sbom-lite does
    not verify signatures, so the default is ``False`` and confidence stays at 0.9.
    """
    return Component(
        name=name,
        version=version,
        package_type=package_type,
        confidence=CONFIDENCE_SIGNED if signed else CONFIDENCE_UNSIGNED,
        method=Method.PACKAGE_DB,
        signed=signed,
        evidence=[file_evidence(root, path, line=line)],
        license=license,
    )


def dedupe_components(components: Iterable[Component]) -> list[Component]:
    """Collapse duplicate observations, keeping the highest confidence deterministically."""
    best: dict[tuple[str, str, str], Component] = {}
    for component in components:
        key = component.dedupe_key
        existing = best.get(key)
        if existing is None or (
            -component.confidence,
            component.purl or "",
        ) < (
            -existing.confidence,
            existing.purl or "",
        ):
            best[key] = component
    return sort_components(best.values())


def dedupe_skips(skipped: Iterable[SkippedFile]) -> list[SkippedFile]:
    """Collapse repeated skip records for the same path, keeping the first reason.

    ``scan`` runs several independent walks over the same tree. A dangling symlink is recorded by
    each walk, but the scan status describes skipped paths, not walk events.
    """
    seen: set[str] = set()
    unique: list[SkippedFile] = []
    for item in skipped:
        if item.path in seen:
            continue
        seen.add(item.path)
        unique.append(item)
    return unique
