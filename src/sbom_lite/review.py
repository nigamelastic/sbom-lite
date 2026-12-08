"""Plain-language review view for low-confidence components.

The ``review`` command exists for people who are not SBOM experts. It shows only components that
were flagged for review and explains, without jargon, how each one got into the inventory and how
to check it.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sbom_lite.exporters.diff import SbomFormatError

_PROPERTY_PREFIX = "sbom-lite:"

_VERIFY_HINT = (
    "check the application's own version output, ask the supplier, or inspect the evidence "
    "above, then correct the inventory"
)


@dataclass(frozen=True, slots=True)
class ReviewItem:
    """One component that a human should look at."""

    name: str
    version: str | None
    confidence: float | None
    method: str | None
    notes: str | None
    evidence: list[str] = field(default_factory=list)


def _review_item_from_cyclonedx(component: dict[str, Any]) -> ReviewItem | None:
    properties = component.get("properties")
    values: dict[str, str] = {}
    evidence: list[str] = []
    if isinstance(properties, list):
        for entry in properties:
            if not isinstance(entry, dict):
                continue
            name = entry.get("name")
            value = entry.get("value")
            if not isinstance(name, str) or not isinstance(value, str):
                continue
            if name == f"{_PROPERTY_PREFIX}evidence":
                evidence.append(value)
            elif name.startswith(_PROPERTY_PREFIX):
                values[name[len(_PROPERTY_PREFIX) :]] = value

    if values.get("needs_review") != "true":
        return None
    confidence = _as_float(values.get("confidence"))
    version = component.get("version")
    name = component.get("name")
    if not isinstance(name, str):
        return None
    return ReviewItem(
        name=name,
        version=version if isinstance(version, str) else None,
        confidence=confidence,
        method=values.get("method"),
        notes=values.get("notes") or None,
        evidence=evidence,
    )


def _parse_comment(comment: str) -> tuple[dict[str, str], list[str]]:
    values: dict[str, str] = {}
    evidence: list[str] = []
    for part in comment.split("; "):
        key, separator, value = part.partition("=")
        if not separator:
            continue
        if key == "evidence":
            evidence.append(value)
        elif key in {"confidence", "method", "needs_review", "notes"}:
            values[key] = value
    return values, evidence


def _review_item_from_spdx(package: dict[str, Any]) -> ReviewItem | None:
    comment = package.get("comment")
    if not isinstance(comment, str):
        return None
    values, evidence = _parse_comment(comment)
    if values.get("needs_review") != "true":
        return None
    name = package.get("name")
    if not isinstance(name, str):
        return None
    version = package.get("versionInfo")
    return ReviewItem(
        name=name,
        version=version if isinstance(version, str) else None,
        confidence=_as_float(values.get("confidence")),
        method=values.get("method"),
        notes=values.get("notes") or None,
        evidence=evidence,
    )


def _as_float(value: str | None) -> float | None:
    if value is None:
        return None
    try:
        return float(value)
    except ValueError:
        return None


def load_review_items(path: Path) -> list[ReviewItem]:
    """Load flagged components from a CycloneDX or SPDX JSON file."""
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise SbomFormatError(f"not valid JSON: {path}") from exc
    if not isinstance(payload, dict):
        raise SbomFormatError(f"expected a JSON object at the top level: {path}")

    items: list[ReviewItem] = []
    if payload.get("bomFormat") == "CycloneDX":
        components = payload.get("components")
        if not isinstance(components, list):
            raise SbomFormatError("CycloneDX document has no components array")
        for component in components:
            if isinstance(component, dict):
                item = _review_item_from_cyclonedx(component)
                if item is not None:
                    items.append(item)
    elif isinstance(payload.get("spdxVersion"), str):
        packages = payload.get("packages")
        if not isinstance(packages, list):
            raise SbomFormatError("SPDX document has no packages array")
        for package in packages:
            if isinstance(package, dict):
                item = _review_item_from_spdx(package)
                if item is not None:
                    items.append(item)
    else:
        raise SbomFormatError(f"unrecognised SBOM format: {path}")

    return sorted(items, key=lambda item: (item.name.casefold(), item.version or ""))


def render_review(items: list[ReviewItem]) -> str:
    """Render review items as plain text for a non-expert reader."""
    if not items:
        return (
            "Nothing needs review. Every component in this inventory came from a source the "
            "tool could read directly.\n"
        )

    lines = [
        f"{len(items)} component(s) need a human to look at them.",
        "These were guessed or only weakly confirmed, so treat them as leads, not facts.",
        "",
    ]
    for index, item in enumerate(items, start=1):
        version = item.version or "unknown version"
        confidence = "unknown" if item.confidence is None else f"{item.confidence:.2f}"
        method = item.method or "unknown"
        lines.append(f"{index}. {item.name} ({version})")
        lines.append(
            f"   How it was identified: {method}, confidence {confidence} "
            f"(1.00 would mean a signed package database entry)."
        )
        lines.append(
            f"   Why it is in the inventory: {item.notes or 'no plain-language note was recorded'}"
        )
        if item.evidence:
            lines.append("   Evidence:")
            for evidence in item.evidence:
                lines.append(f"     - {evidence}")
        lines.append(f"   How to verify: {_VERIFY_HINT}.")
        lines.append("")

    return "\n".join(lines).rstrip("\n") + "\n"
