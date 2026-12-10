"""Component and evidence models.

The data contract is ``SPEC.md`` §5. Two rules matter more than the field list:

* A component that was inferred can never claim confidence ``1.0``.
* Any component below ``0.7`` is flagged ``needs_review`` automatically.

Models are strict about extra fields so a collector cannot smuggle in unvalidated data.
"""

from __future__ import annotations

import string
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Literal, Self
from urllib.parse import quote

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from sbom_lite.redact import redact

#: Confidence ceiling for a component identified only by inference. ``SPEC.md`` §5 puts most
#: heuristics at 0.2-0.6; ``TASKS.md`` T-06 allows up to 0.8 for a strong partial match. The
#: higher of the two is enforced here so neither document is violated.
INFERRED_CONFIDENCE_CEILING = 0.8

#: Components below this confidence are queued for human review.
REVIEW_THRESHOLD = 0.7

#: Confidence for an unsigned package-database entry.
UNSIGNED_PACKAGE_DB_CEILING = 0.9

_ALLOWED_ALGORITHMS: dict[str, int] = {"sha256": 64, "sha1": 40, "md5": 32}

#: Purl types this project emits. Unknown types are rejected so a typo cannot produce an
#: invalid purl that downstream tools silently drop.
KNOWN_PURL_TYPES = frozenset(
    {
        "apk",
        "brew",
        "cargo",
        "deb",
        "gem",
        "generic",
        "golang",
        "npm",
        "pypi",
        "rpm",
    }
)

_SLASH_NAMESPACE_TYPES = frozenset({"golang", "npm"})


class Method(StrEnum):
    """How a component's identity was established."""

    PACKAGE_DB = "package_db"
    HASH_INDEX = "hash_index"
    INFERRED = "inferred"


@dataclass(frozen=True, slots=True)
class ScanStatus:
    """Completeness metadata that travels with an exported SBOM.

    ``complete=False`` means the collector stopped early. The reason is a plain-language string
    such as a time budget or file limit, and the counts describe what was skipped or truncated.
    """

    complete: bool
    reason: str | None = None
    skipped: int = 0
    truncated: int = 0
    max_seconds: int | None = None


class Evidence(BaseModel):
    """A pointer to why we believe something is installed.

    Evidence never contains file contents. It contains a location, and for hash evidence the
    digest and algorithm.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    type: Literal["file", "hash", "manifest"]
    path: str | None = Field(default=None, max_length=4096)
    line: int | None = Field(default=None, ge=1)
    offset: int | None = Field(default=None, ge=0)
    algorithm: Literal["sha256", "sha1", "md5"] | None = None
    value: str | None = Field(default=None, max_length=1024)

    @field_validator("path", "value")
    @classmethod
    def _redact(cls, value: str | None) -> str | None:
        return None if value is None else redact(value)

    @model_validator(mode="after")
    def _check_shape(self) -> Self:
        if self.type in {"file", "manifest"} and not self.path:
            raise ValueError(f"{self.type} evidence requires a path")
        if self.type == "hash":
            if self.algorithm is None:
                raise ValueError("hash evidence requires an algorithm")
            if not self.value:
                raise ValueError("hash evidence requires a value")
            expected = _ALLOWED_ALGORITHMS[self.algorithm]
            if len(self.value) != expected or any(
                character not in string.hexdigits for character in self.value
            ):
                raise ValueError(
                    f"{self.algorithm} evidence requires {expected} hexadecimal characters"
                )
        return self


def build_purl(name: str, version: str | None = None, package_type: str = "generic") -> str:
    """Build a deterministic package URL from a name and optional version.

    Percent-encoding follows the purl specification closely enough for the types this project
    emits: the type and known namespace separators are preserved, everything else is encoded.
    """
    normalised_type = package_type.strip().lower()
    if normalised_type not in KNOWN_PURL_TYPES:
        raise ValueError(f"unsupported purl type: {package_type!r}")

    normalised_name = name.strip()
    if not normalised_name:
        raise ValueError("cannot build a purl from an empty name")
    if normalised_type == "pypi":
        # PEP 503 normalisation: lowercase, runs of -, _ and . collapse to a single hyphen.
        normalised_name = normalised_name.lower()
        for separator in ("-", "_", "."):
            normalised_name = normalised_name.replace(separator, "-")
        while "--" in normalised_name:
            normalised_name = normalised_name.replace("--", "-")

    safe = "/" if normalised_type in _SLASH_NAMESPACE_TYPES else ""
    encoded_name = quote(normalised_name, safe=safe)
    purl = f"pkg:{normalised_type}/{encoded_name}"
    if version:
        purl = f"{purl}@{quote(version.strip(), safe='.-_+~')}"
    return purl


class Component(BaseModel):
    """One identified piece of software.

    ``purl`` is derived from ``name``, ``version`` and ``package_type`` when not supplied.
    """

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=512)
    version: str | None = Field(default=None, max_length=256)
    purl: str | None = Field(default=None, max_length=2048)
    package_type: str = Field(default="generic", max_length=32)
    confidence: float = Field(ge=0.0, le=1.0)
    method: Method
    evidence: list[Evidence] = Field(default_factory=list)
    needs_review: bool = False
    license: str | None = Field(default=None, max_length=256)
    notes: str | None = Field(default=None, max_length=2048)
    signed: bool = False

    @field_validator("name", "version")
    @classmethod
    def _clean_identity(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("identity fields cannot be blank")
        if any(character in cleaned for character in "\x00\n\r\t"):
            raise ValueError("identity fields cannot contain control characters")
        return cleaned

    @field_validator("license")
    @classmethod
    def _clean_license(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = redact(value).strip()
        return cleaned or None

    @field_validator("notes")
    @classmethod
    def _redact_notes(cls, value: str | None) -> str | None:
        return None if value is None else redact(value)

    @field_validator("package_type")
    @classmethod
    def _known_type(cls, value: str) -> str:
        normalised = value.strip().lower()
        if normalised not in KNOWN_PURL_TYPES:
            raise ValueError(f"unsupported package type: {value!r}")
        return normalised

    @model_validator(mode="after")
    def _enforce_honesty(self) -> Self:
        if not self.evidence:
            raise ValueError("every component needs at least one evidence pointer")

        if self.method is Method.INFERRED:
            if self.confidence > INFERRED_CONFIDENCE_CEILING:
                raise ValueError(
                    f"inferred components cannot exceed confidence "
                    f"{INFERRED_CONFIDENCE_CEILING} (got {self.confidence})"
                )
            if not self.notes:
                raise ValueError("inferred components need a plain-language note")

        if self.method is Method.HASH_INDEX and not any(
            item.type == "hash" for item in self.evidence
        ):
            raise ValueError("hash-index components need hash evidence")

        if (
            self.method is Method.PACKAGE_DB
            and not self.signed
            and self.confidence > UNSIGNED_PACKAGE_DB_CEILING
        ):
            raise ValueError(
                f"unsigned package-database entries cannot exceed confidence "
                f"{UNSIGNED_PACKAGE_DB_CEILING}; pass signed=True only when a signature "
                f"was actually verified"
            )

        if self.confidence == 1.0 and not (self.method is Method.PACKAGE_DB and self.signed):
            raise ValueError("confidence 1.0 is reserved for signed package-database entries")

        if self.confidence < REVIEW_THRESHOLD:
            self.needs_review = True

        if self.purl is None:
            self.purl = build_purl(self.name, self.version, self.package_type)
        else:
            if not self.purl.startswith("pkg:"):
                raise ValueError("purl must start with 'pkg:'")
            if any(character.isspace() for character in self.purl):
                raise ValueError("purl cannot contain whitespace")

        return self

    @property
    def dedupe_key(self) -> tuple[str, str, str]:
        """Identity used to collapse duplicate observations from different collectors."""
        return (self.package_type, self.name.casefold(), self.version or "")

    @property
    def sort_key(self) -> tuple[str, str, str]:
        """Deterministic output ordering: name, then version, then package type."""
        return (self.name.casefold(), self.version or "", self.package_type)

    def to_dict(self) -> dict[str, Any]:
        """Plain JSON-ready mapping, with enum values as strings."""
        return self.model_dump(mode="json")


def sort_components(components: Iterable[Component]) -> list[Component]:
    """Return components in deterministic order."""
    return sorted(components, key=lambda component: component.sort_key)
