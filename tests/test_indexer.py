"""Tests for the bundled index loader and lookup behaviour."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from sbom_lite.indexer import (
    ComponentIndex,
    IndexEntry,
    IndexFormatError,
    default_index_path,
    load_index,
)

ENTRY: dict[str, Any] = {
    "sha256": "a" * 64,
    "name": "libsynthetic-test",
    "version": "1.0.0",
    "purl": "pkg:generic/libsynthetic-test@1.0.0",
    "license": "MIT",
}


def document(*entries: dict[str, Any], **overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "schema_version": 1,
        "index_version": "9.9.9",
        "generated_by": "tests",
        "synthetic": True,
        "entries": list(entries) or [ENTRY],
    }
    payload.update(overrides)
    return payload


def write_index(tmp_path: Path, payload: object) -> Path:
    path = tmp_path / "index.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_bundled_index_loads() -> None:
    index = load_index()

    assert len(index) == 20
    assert index.index_version == "1.0.0"
    assert {entry.license for entry in index.entries} <= {
        "MIT",
        "Apache-2.0",
        "BSD-3-Clause",
        "ISC",
        "MPL-2.0",
    }


def test_bundled_index_is_synthetic_and_self_consistent() -> None:
    payload = json.loads(default_index_path().read_text(encoding="utf-8"))

    assert payload["synthetic"] is True
    assert len(payload["entries"]) == 20
    digests = [entry["sha256"] for entry in payload["entries"]]
    assert digests == sorted(digests)
    assert len(set(digests)) == len(digests)

    for entry in payload["entries"]:
        assert entry["name"].startswith("libsynthetic-")
        expected = hashlib.sha256(
            f"sbom-lite synthetic:{entry['name']}:{entry['version']}".encode()
        ).hexdigest()
        assert entry["sha256"] == expected
        assert entry["purl"] == f"pkg:generic/{entry['name']}@{entry['version']}"


def test_lookup_exact_and_miss() -> None:
    index = load_index()
    entry = index.entries[0]

    assert index.lookup(entry.sha256) == entry
    assert index.lookup("0" * 64) is None


def test_lookup_normalises_case_and_whitespace() -> None:
    index = load_index()
    entry = index.entries[0]

    assert index.lookup(entry.sha256.upper()) == entry
    assert index.lookup(f"  {entry.sha256}\n") == entry


def test_lookup_many_is_sorted_and_deduplicated() -> None:
    index = load_index()
    first, second = index.entries[0], index.entries[1]

    forwards = index.lookup_many([first.sha256, second.sha256, "0" * 64])
    backwards = index.lookup_many([second.sha256, first.sha256, first.sha256])

    assert forwards == backwards
    assert [entry.sha256 for entry in forwards] == sorted([first.sha256, second.sha256])
    assert len(backwards) == 2


def test_duplicate_hash_is_kept_and_exposed(tmp_path: Path) -> None:
    other = {**ENTRY, "name": "libsynthetic-aaa", "purl": "pkg:generic/libsynthetic-aaa@1.0.0"}
    index = load_index(write_index(tmp_path, document(ENTRY, other)))

    matches = index.lookup_all("a" * 64)
    assert len(matches) == 2
    # lookup() must be deterministic: lexicographically first name wins.
    assert index.lookup("a" * 64) is not None
    assert index.lookup("a" * 64).name == "libsynthetic-aaa"  # type: ignore[union-attr]


def test_index_entries_are_sorted_by_digest(tmp_path: Path) -> None:
    entry_b = {**ENTRY, "sha256": "b" * 64}
    entry_a = {**ENTRY, "sha256": "c" * 64}
    index = load_index(write_index(tmp_path, document(entry_b, entry_a)))

    assert [entry.sha256 for entry in index.entries] == ["b" * 64, "c" * 64]


def test_malformed_json_is_a_format_error(tmp_path: Path) -> None:
    path = tmp_path / "index.json"
    path.write_text("{not json", encoding="utf-8")

    with pytest.raises(IndexFormatError, match="not valid JSON"):
        load_index(path)


@pytest.mark.parametrize(
    "payload",
    [
        document(entries=[]),
        document({**ENTRY, "sha256": "too-short"}),
        document({**ENTRY, "purl": "lib-no-scheme"}),
        document(schema_version=2),
        {"entries": [ENTRY]},
        [],
    ],
)
def test_schema_violations_are_format_errors(tmp_path: Path, payload: object) -> None:
    with pytest.raises(IndexFormatError, match="schema"):
        load_index(write_index(tmp_path, payload))


def test_oversized_index_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "index.json"
    path.write_bytes(b"{" + b" " * (8 * 1024 * 1024))

    with pytest.raises(IndexFormatError, match="8 MiB"):
        load_index(path)


def test_missing_index_is_an_os_error(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_index(tmp_path / "nope.json")


def test_component_index_requires_entries_to_build() -> None:
    index = ComponentIndex.from_entries(
        [IndexEntry(**{**ENTRY, "sha256": "d" * 64})], index_version="1.0.0"
    )

    assert len(index) == 1
    assert index.lookup("d" * 64) is not None
    assert index.lookup("e" * 64) is None
