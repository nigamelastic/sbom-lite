"""CycloneDX 1.5 JSON exporter.

Every component becomes a CycloneDX ``library`` with a purl. Confidence, method, review state,
and evidence travel as ``sbom-lite:*`` properties so a downstream reader can tell an inference
from a confirmed package-database entry. Timestamps are optional and omitted by default, which is
what makes byte-identical output possible.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any

from sbom_lite import __version__
from sbom_lite.models import Component, Evidence, ScanStatus, sort_components

#: SPDX identifiers common enough to emit as ``license.id``. Anything else is emitted as
#: ``license.name`` because CycloneDX validates ``license.id`` against the SPDX enum.
COMMON_SPDX_IDS = frozenset(
    {
        "0BSD",
        "AGPL-3.0-only",
        "AGPL-3.0-or-later",
        "Apache-2.0",
        "Artistic-2.0",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "BSL-1.0",
        "CC0-1.0",
        "EPL-2.0",
        "GPL-2.0-only",
        "GPL-2.0-or-later",
        "GPL-3.0-only",
        "GPL-3.0-or-later",
        "ISC",
        "LGPL-2.1-only",
        "LGPL-2.1-or-later",
        "LGPL-3.0-only",
        "LGPL-3.0-or-later",
        "MIT",
        "MPL-2.0",
        "Python-2.0",
        "Unlicense",
        "Zlib",
    }
)

_HASH_ALGORITHMS = {"sha256": "SHA-256", "sha1": "SHA-1", "md5": "MD5"}


def _format_timestamp(value: datetime | None) -> str | None:
    if value is None:
        return None
    moment = value if value.tzinfo is not None else value.replace(tzinfo=UTC)
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _evidence_text(evidence: Evidence) -> str:
    if evidence.type == "hash":
        return f"hash:{evidence.algorithm}:{evidence.value}"
    location = evidence.path or ""
    if evidence.line is not None:
        return f"{evidence.type}:{location}:{evidence.line}"
    if evidence.offset is not None:
        return f"{evidence.type}:{location}:@{evidence.offset}"
    return f"{evidence.type}:{location}"


def _license(component: Component) -> list[dict[str, Any]] | None:
    if not component.license:
        return None
    if component.license in COMMON_SPDX_IDS:
        return [{"license": {"id": component.license}}]
    return [{"license": {"name": component.license}}]


def _hashes(component: Component) -> list[dict[str, str]] | None:
    hashes = [
        {
            "alg": _HASH_ALGORITHMS[item.algorithm],
            "content": item.value,
        }
        for item in component.evidence
        if item.type == "hash"
        and item.algorithm is not None
        and item.value is not None
        and item.algorithm in _HASH_ALGORITHMS
    ]
    return hashes or None


def _properties(component: Component) -> list[dict[str, str]]:
    properties = [
        {"name": "sbom-lite:confidence", "value": str(component.confidence)},
        {"name": "sbom-lite:method", "value": component.method.value},
        {"name": "sbom-lite:needs_review", "value": str(component.needs_review).lower()},
        {"name": "sbom-lite:signed", "value": str(component.signed).lower()},
    ]
    for evidence in component.evidence:
        properties.append({"name": "sbom-lite:evidence", "value": _evidence_text(evidence)})
    if component.notes:
        properties.append({"name": "sbom-lite:notes", "value": component.notes})
    return properties


def _scan_properties(status: ScanStatus) -> list[dict[str, str]]:
    properties = [
        {"name": "sbom-lite:scan:complete", "value": str(status.complete).lower()},
        {"name": "sbom-lite:scan:skipped", "value": str(status.skipped)},
        {"name": "sbom-lite:scan:truncated", "value": str(status.truncated)},
    ]
    if status.max_seconds is not None:
        properties.append({"name": "sbom-lite:scan:max_seconds", "value": str(status.max_seconds)})
    if status.reason:
        properties.append({"name": "sbom-lite:scan:reason", "value": status.reason})
    return properties


def _component(component: Component) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "type": "library",
        "name": component.name,
        "purl": component.purl,
        "properties": _properties(component),
    }
    if component.version is not None:
        payload["version"] = component.version
    hashes = _hashes(component)
    if hashes is not None:
        payload["hashes"] = hashes
    licenses = _license(component)
    if licenses is not None:
        payload["licenses"] = licenses
    return payload


def to_cyclonedx(
    components: Iterable[Component],
    *,
    timestamp: datetime | None = None,
    tool_version: str = __version__,
    status: ScanStatus | None = None,
) -> dict[str, Any]:
    """Build a CycloneDX 1.5 document as a plain mapping."""
    ordered = sort_components(components)
    metadata: dict[str, Any] = {
        "tools": [
            {
                "vendor": "sbom-lite",
                "name": "sbom-lite",
                "version": tool_version,
            }
        ]
    }
    stamp = _format_timestamp(timestamp)
    if stamp is not None:
        metadata["timestamp"] = stamp
    if status is not None:
        metadata["properties"] = _scan_properties(status)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": metadata,
        "components": [_component(component) for component in ordered],
    }


def render_cyclonedx(
    components: Iterable[Component],
    *,
    timestamp: datetime | None = None,
    tool_version: str = __version__,
    status: ScanStatus | None = None,
) -> str:
    """Render a CycloneDX 1.5 JSON document with a trailing newline.

    With ``timestamp=None`` the output is byte-identical for the same components.
    """
    payload = to_cyclonedx(
        components,
        timestamp=timestamp,
        tool_version=tool_version,
        status=status,
    )
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
