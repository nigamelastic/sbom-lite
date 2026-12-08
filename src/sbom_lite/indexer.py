"""Load and query the bundled component index.

The index maps a SHA-256 digest to a component identity. It is versioned, sorted, and offline.
Lookups return entries in a deterministic order even when two components share a file hash.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from sbom_lite.safefs import read_text_bounded

_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class IndexFormatError(ValueError):
    """Raised when an index file is missing required structure or contains invalid values."""


class IndexEntry(BaseModel):
    """One known component, keyed by the SHA-256 of one of its files."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    sha256: str
    name: str = Field(min_length=1, max_length=512)
    version: str = Field(min_length=1, max_length=256)
    purl: str = Field(min_length=4, max_length=2048)
    license: str | None = Field(default=None, max_length=256)

    @field_validator("sha256")
    @classmethod
    def _lowercase_digest(cls, value: str) -> str:
        digest = value.strip().lower()
        if not _SHA256.fullmatch(digest):
            raise ValueError("sha256 must be 64 hexadecimal characters")
        return digest

    @field_validator("purl")
    @classmethod
    def _purl_scheme(cls, value: str) -> str:
        if not value.startswith("pkg:"):
            raise ValueError("purl must start with 'pkg:'")
        return value


class IndexDocument(BaseModel):
    """The on-disk index document."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1
    index_version: str = Field(min_length=1, max_length=64)
    generated_by: str = Field(min_length=1, max_length=512)
    synthetic: bool = True
    entries: list[IndexEntry] = Field(min_length=1)


@dataclass(frozen=True, slots=True)
class ComponentIndex:
    """An immutable, queryable index."""

    index_version: str
    entries: tuple[IndexEntry, ...]
    _by_hash: Mapping[str, tuple[IndexEntry, ...]]

    @classmethod
    def from_entries(cls, entries: Iterable[IndexEntry], *, index_version: str) -> ComponentIndex:
        ordered = tuple(sorted(entries, key=lambda entry: entry.sha256))
        grouped: dict[str, list[IndexEntry]] = {}
        for entry in ordered:
            grouped.setdefault(entry.sha256, []).append(entry)
        frozen = {
            digest: tuple(
                sorted(matches, key=lambda entry: (entry.name, entry.version, entry.purl))
            )
            for digest, matches in grouped.items()
        }
        return cls(
            index_version=index_version,
            entries=ordered,
            _by_hash=MappingProxyType(frozen),
        )

    def lookup(self, sha256: str) -> IndexEntry | None:
        """Return one deterministic match for *sha256*, or ``None``.

        When two components ship the same file, the lexicographically first match is returned.
        Use :meth:`lookup_all` to see the ambiguity.
        """
        matches = self.lookup_all(sha256)
        return matches[0] if matches else None

    def lookup_all(self, sha256: str) -> tuple[IndexEntry, ...]:
        """Return every entry matching *sha256*, sorted by name, version, and purl."""
        return self._by_hash.get(sha256.strip().lower(), ())

    def lookup_many(self, hashes: Iterable[str]) -> tuple[IndexEntry, ...]:
        """Return all matches for several digests, de-duplicated and deterministically sorted."""
        found: dict[tuple[str, str, str, str], IndexEntry] = {}
        for digest in hashes:
            for entry in self.lookup_all(digest):
                found[(entry.sha256, entry.name, entry.version, entry.purl)] = entry
        return tuple(found[key] for key in sorted(found))

    def __len__(self) -> int:
        return len(self.entries)


def default_index_path() -> Path:
    """Path to the index bundled with the installed package."""
    return Path(__file__).resolve().with_name("data") / "index.json"


def load_index(path: Path | None = None) -> ComponentIndex:
    """Load and validate an index file.

    Raises
    ------
    IndexFormatError
        If the file is not valid JSON, does not match the schema, or violates a value rule.
    OSError
        If the file cannot be read. A missing index is a setup problem, not a format problem.
    """
    index_path = default_index_path() if path is None else path
    result = read_text_bounded(index_path)
    if result.truncated:
        raise IndexFormatError(f"index file is larger than the 8 MiB limit: {index_path}")

    try:
        payload = json.loads(result.text)
    except json.JSONDecodeError as exc:
        raise IndexFormatError(f"index is not valid JSON: {exc}") from exc

    try:
        document = IndexDocument.model_validate(payload)
    except ValidationError as exc:
        raise IndexFormatError(f"index does not match the expected schema: {exc}") from exc

    return ComponentIndex.from_entries(document.entries, index_version=document.index_version)
