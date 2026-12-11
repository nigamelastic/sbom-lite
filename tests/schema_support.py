"""Validate exporter output against the published CycloneDX 1.5 and SPDX 2.3 schemas.

The schemas are vendored under ``tests/schemas/published`` so the test suite stays offline and
deterministic. CycloneDX splits its schema across three files (BOM, SPDX licence ids, and JSON
schema form), so the validator is built with a local registry keyed by each schema's ``$id``.

Provenance and checksums live in ``tests/schemas/published/SOURCES.json`` and are asserted by
``test_published_schemas_are_unmodified``. To refresh them, follow the README in that directory.
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

import jsonschema
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

SCHEMA_DIR = Path(__file__).resolve().parent / "schemas" / "published"
CYCLONEDX_FILES = ("bom-1.5.schema.json", "spdx.schema.json", "jsf-0.82.schema.json")


def _load(name: str) -> dict[str, Any]:
    payload: dict[str, Any] = json.loads((SCHEMA_DIR / name).read_text(encoding="utf-8"))
    return payload


@lru_cache(maxsize=1)
def cyclonedx_validator() -> jsonschema.Draft7Validator:
    resources: dict[str, Resource[Any]] = {}
    for name in CYCLONEDX_FILES:
        schema = _load(name)
        resources[schema["$id"]] = Resource.from_contents(schema, default_specification=DRAFT7)
    registry: Registry[Any] = Registry().with_resources(resources.items())
    return jsonschema.Draft7Validator(_load("bom-1.5.schema.json"), registry=registry)


@lru_cache(maxsize=1)
def spdx_validator() -> jsonschema.Draft7Validator:
    return jsonschema.Draft7Validator(_load("spdx-2.3.schema.json"))


def _assert_valid(payload: dict[str, Any], validator: jsonschema.Draft7Validator) -> None:
    errors = sorted(validator.iter_errors(payload), key=lambda error: list(error.path))
    if errors:
        details = "\n".join(
            f"{'/'.join(str(part) for part in error.path) or '<root>'}: {error.message}"
            for error in errors
        )
        raise AssertionError(f"document does not match the published schema:\n{details}")


def assert_valid_cyclonedx(payload: dict[str, Any]) -> None:
    """Fail with a readable message when a document violates CycloneDX 1.5."""
    _assert_valid(payload, cyclonedx_validator())


def assert_valid_spdx(payload: dict[str, Any]) -> None:
    """Fail with a readable message when a document violates SPDX 2.3."""
    _assert_valid(payload, spdx_validator())
