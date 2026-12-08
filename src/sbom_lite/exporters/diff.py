"""Compare two SBOMs and report added, removed, and changed components.

Both exporters can be read back. Identity is ``(package type, case-folded name)``; a version
change is reported as ``changed`` rather than as one removal and one addition. Output is sorted so
the same pair of SBOMs always produces the same diff.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sbom_lite.models import Component


class SbomFormatError(ValueError):
    """Raised when a file is not a CycloneDX or SPDX document this tool understands."""


@dataclass(frozen=True, slots=True)
class ComponentRef:
    """The identity fields needed for a diff, without confidence or evidence."""

    name: str
    version: str | None
    package_type: str

    @property
    def identity(self) -> tuple[str, str]:
        return (self.package_type, self.name.casefold())


@dataclass(frozen=True, slots=True)
class ChangedComponent:
    """A component whose version changed between two scans."""

    before: ComponentRef
    after: ComponentRef


@dataclass(slots=True)
class DiffResult:
    """The result of comparing two SBOMs."""

    added: list[ComponentRef]
    removed: list[ComponentRef]
    changed: list[ChangedComponent]

    @property
    def counts(self) -> dict[str, int]:
        return {
            "added": len(self.added),
            "removed": len(self.removed),
            "changed": len(self.changed),
        }

    def is_empty(self) -> bool:
        return not (self.added or self.removed or self.changed)

    def summary(self) -> str:
        """A short, plain-language summary for the CLI."""
        if self.is_empty():
            return "No component changes."
        counts = self.counts
        return f"{counts['added']} added, {counts['removed']} removed, {counts['changed']} changed."


def ref_from_component(component: Component) -> ComponentRef:
    return ComponentRef(
        name=component.name,
        version=component.version,
        package_type=component.package_type,
    )


def _purl_type(purl: str | None) -> str:
    if not purl or not purl.startswith("pkg:"):
        return "generic"
    remainder = purl[len("pkg:") :]
    return remainder.split("/", 1)[0] or "generic"


def diff_components(
    previous: Iterable[ComponentRef],
    current: Iterable[ComponentRef],
) -> DiffResult:
    """Compare two component lists by identity and version."""
    before = {reference.identity: reference for reference in previous}
    after = {reference.identity: reference for reference in current}

    added = sorted(
        (after[key] for key in after.keys() - before.keys()),
        key=lambda reference: (
            reference.package_type,
            reference.name.casefold(),
            reference.version or "",
        ),
    )
    removed = sorted(
        (before[key] for key in before.keys() - after.keys()),
        key=lambda reference: (
            reference.package_type,
            reference.name.casefold(),
            reference.version or "",
        ),
    )
    changed = sorted(
        (
            ChangedComponent(before=before[key], after=after[key])
            for key in before.keys() & after.keys()
            if before[key].version != after[key].version
        ),
        key=lambda change: (change.after.package_type, change.after.name.casefold()),
    )
    return DiffResult(added=added, removed=removed, changed=changed)


def diff_files(previous_path: Path, current_path: Path) -> DiffResult:
    """Compare two exported SBOM files."""
    return diff_components(
        load_components(previous_path),
        load_components(current_path),
    )


def load_components(path: Path) -> list[ComponentRef]:
    """Read component references from a CycloneDX 1.5 or SPDX 2.3 JSON file."""
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SbomFormatError(f"not valid JSON: {path}") from exc

    if not isinstance(payload, dict):
        raise SbomFormatError(f"expected a JSON object at the top level: {path}")
    if payload.get("bomFormat") == "CycloneDX":
        return _from_cyclonedx(payload)
    if isinstance(payload.get("spdxVersion"), str):
        return _from_spdx(payload)
    raise SbomFormatError(f"unrecognised SBOM format: {path}")


def _from_cyclonedx(payload: dict[str, Any]) -> list[ComponentRef]:
    components = payload.get("components")
    if not isinstance(components, list):
        raise SbomFormatError("CycloneDX document has no components array")

    references: list[ComponentRef] = []
    for entry in components:
        if not isinstance(entry, dict):
            continue
        name = entry.get("name")
        if not isinstance(name, str) or not name:
            continue
        version = entry.get("version")
        purl = entry.get("purl")
        references.append(
            ComponentRef(
                name=name,
                version=version if isinstance(version, str) else None,
                package_type=_purl_type(purl if isinstance(purl, str) else None),
            )
        )
    return sorted(
        references, key=lambda reference: (reference.package_type, reference.name.casefold())
    )


def _from_spdx(payload: dict[str, Any]) -> list[ComponentRef]:
    packages = payload.get("packages")
    if not isinstance(packages, list):
        raise SbomFormatError("SPDX document has no packages array")

    references: list[ComponentRef] = []
    for entry in packages:
        if not isinstance(entry, dict):
            continue
        name = entry.get("name")
        if not isinstance(name, str) or not name:
            continue
        version = entry.get("versionInfo")
        purl: str | None = None
        external_refs = entry.get("externalRefs")
        if isinstance(external_refs, list):
            for reference in external_refs:
                if (
                    isinstance(reference, dict)
                    and reference.get("referenceType") == "purl"
                    and isinstance(reference.get("referenceLocator"), str)
                ):
                    purl = reference["referenceLocator"]
                    break
        references.append(
            ComponentRef(
                name=name,
                version=version if isinstance(version, str) else None,
                package_type=_purl_type(purl),
            )
        )
    return sorted(
        references, key=lambda reference: (reference.package_type, reference.name.casefold())
    )
