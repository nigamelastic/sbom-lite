"""Collectors for language package metadata: pip, npm, gem, cargo, and Go.

Rules applied consistently:

* Parse files only. No package manager is executed, and no Ruby or JavaScript is evaluated.
* pip, npm, and Cargo.lock metadata is treated as an unsigned package-database entry (confidence
  0.9). It is metadata written by the package manager, not something sbom-lite verified.
* Ruby gemspecs are code. They are parsed with a deliberately narrow regular expression, never
  executed, and the result is ``method="inferred"`` with confidence 0.6 and an explanation.
* Go module-cache directories are an inference from a directory name, so they are also
  ``method="inferred"`` at 0.6. A Go ``go.mod`` require entry is stronger and is 0.9.
* Licences are only reported when the metadata contains one.
"""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Iterator
from email.parser import Parser
from pathlib import Path
from typing import Any

from sbom_lite.collectors.base import (
    CollectorResult,
    dedupe_components,
    file_evidence,
    package_db_component,
)
from sbom_lite.models import Component, Evidence, Method
from sbom_lite.safefs import (
    MAX_FILES_PER_SCAN,
    Deadline,
    read_text_bounded,
    relative_posix,
    walk_files,
)

CONFIDENCE_MANIFEST = 0.9
CONFIDENCE_TEXTUAL_GEMSPEC = 0.6
CONFIDENCE_MODULE_CACHE = 0.6

_GEMSPEC_NAME = re.compile(r"\.name\s*=\s*[\"']([^\"']+)[\"']")
_GEMSPEC_VERSION = re.compile(r"\.version\s*=\s*(?:Gem::Version\.new\(\s*)?[\"']([^\"']+)[\"']")
_GEMSPEC_LICENSE = re.compile(r"\.license\s*=\s*[\"']([^\"']+)[\"']")
_GEMSPEC_LICENSES = re.compile(r"\.licenses\s*=\s*\[\s*[\"']([^\"']+)[\"']")
_GO_REQUIRE_SINGLE = re.compile(r"^\s*require\s+(?P<module>\S+)\s+(?P<version>v\S+)")
_GO_REQUIRE_BLOCK_START = re.compile(r"^\s*require\s*\(\s*$")
_GO_REQUIRE_BLOCK_LINE = re.compile(r"^\s*(?P<module>\S+)\s+(?P<version>v\S+)")
_GO_BLOCK_END = re.compile(r"^\s*\)\s*$")


def _manifest_component(
    *,
    name: str,
    version: str,
    package_type: str,
    root: Path,
    path: Path,
    license: str | None = None,
    confidence: float = CONFIDENCE_MANIFEST,
    method: Method = Method.PACKAGE_DB,
    notes: str | None = None,
    line: int | None = None,
) -> Component:
    evidence = (
        file_evidence(root, path, line=line)
        if line is not None
        else Evidence(type="manifest", path=relative_posix(root, path))
    )
    return Component(
        name=name,
        version=version,
        package_type=package_type,
        confidence=confidence,
        method=method,
        evidence=[evidence],
        license=license,
        notes=notes,
    )


def _short_license(value: str | None) -> str | None:
    """Accept a licence only when it looks like an identifier, not a wall of licence text."""
    if not value:
        return None
    candidate = value.strip()
    if not candidate or len(candidate) > 64 or "\n" in candidate:
        return None
    return candidate


def _line_of(text: str, prefix: str) -> int:
    for number, line in enumerate(text.splitlines(), start=1):
        if line.startswith(prefix):
            return number
    return 1


def _relative_parts(root: Path, path: Path) -> tuple[str, ...]:
    try:
        return path.relative_to(root).parts
    except ValueError:
        return path.parts


def _iter_paths(
    files: list[Path],
    deadline: Deadline | None,
    result: CollectorResult,
) -> Iterator[Path]:
    """Yield files until the budget runs out, marking the result incomplete once."""
    for path in files:
        if deadline is not None and deadline.expired():
            result.mark_incomplete(deadline)
            return
        yield path


def _collect_pip(
    root: Path,
    files: list[Path],
    result: CollectorResult,
    deadline: Deadline | None = None,
) -> None:
    for path in _iter_paths(files, deadline, result):
        parent = path.parent.name
        is_metadata = path.name == "METADATA" and parent.endswith(".dist-info")
        is_pkg_info = path.name == "PKG-INFO" and parent.endswith(".egg-info")
        if not (is_metadata or is_pkg_info):
            continue

        read = read_text_bounded(path)
        if read.truncated:
            result.truncated.append(relative_posix(root, path))
            result.warnings.append(f"pip metadata truncated at 8 MiB: {relative_posix(root, path)}")
        message = Parser().parsestr(read.text, headersonly=True)
        name = message.get("Name")
        version = message.get("Version")
        if not name or not version:
            result.warnings.append(
                f"pip metadata at {relative_posix(root, path)} has no Name or Version"
            )
            continue
        license_value = _short_license(message.get("License-Expression") or message.get("License"))
        result.components.append(
            _manifest_component(
                name=name,
                version=version,
                package_type="pypi",
                root=root,
                path=path,
                license=license_value,
                line=_line_of(read.text, "Name:"),
            )
        )


def _npm_tail(root: Path, path: Path) -> tuple[str, ...] | None:
    """Return the package directory segments below ``node_modules``, if this is an installed
    package manifest."""
    if path.name != "package.json":
        return None
    parts = _relative_parts(root, path)
    indices = [index for index, part in enumerate(parts) if part == "node_modules"]
    if not indices:
        return None
    tail = parts[indices[-1] + 1 : -1]
    if len(tail) == 1:
        return tail
    if len(tail) == 2 and tail[0].startswith("@"):
        return tail
    return None


def _npm_license(payload: dict[str, Any]) -> str | None:
    value = payload.get("license")
    if isinstance(value, str):
        return _short_license(value)
    if isinstance(value, dict):
        license_type = value.get("type")
        if isinstance(license_type, str):
            return _short_license(license_type)
    return None


def _collect_npm(
    root: Path,
    files: list[Path],
    result: CollectorResult,
    deadline: Deadline | None = None,
) -> None:
    for path in _iter_paths(files, deadline, result):
        tail = _npm_tail(root, path)
        if tail is None:
            continue

        read = read_text_bounded(path)
        if read.truncated:
            result.truncated.append(relative_posix(root, path))
        try:
            payload = json.loads(read.text)
        except json.JSONDecodeError:
            result.warnings.append(f"npm manifest is not valid JSON: {relative_posix(root, path)}")
            continue
        if not isinstance(payload, dict):
            result.warnings.append(f"npm manifest is not an object: {relative_posix(root, path)}")
            continue

        name = payload.get("name")
        version = payload.get("version")
        if not isinstance(name, str) or not isinstance(version, str) or not name or not version:
            result.warnings.append(
                f"npm manifest at {relative_posix(root, path)} has no name or version"
            )
            continue
        result.components.append(
            _manifest_component(
                name=name,
                version=version,
                package_type="npm",
                root=root,
                path=path,
                license=_npm_license(payload),
            )
        )


def _gemspec_value(pattern: re.Pattern[str], text: str) -> str | None:
    match = pattern.search(text)
    return match.group(1).strip() if match else None


def _collect_gem(
    root: Path,
    files: list[Path],
    result: CollectorResult,
    deadline: Deadline | None = None,
) -> None:
    for path in _iter_paths(files, deadline, result):
        if path.suffix != ".gemspec" or path.parent.name != "specifications":
            continue

        read = read_text_bounded(path)
        if read.truncated:
            result.truncated.append(relative_posix(root, path))
        name = _gemspec_value(_GEMSPEC_NAME, read.text)
        version = _gemspec_value(_GEMSPEC_VERSION, read.text)
        if not name or not version:
            result.warnings.append(
                f"gemspec at {relative_posix(root, path)} has no simple name/version assignment"
            )
            continue
        license_value = _gemspec_value(_GEMSPEC_LICENSE, read.text) or _gemspec_value(
            _GEMSPEC_LICENSES, read.text
        )
        result.components.append(
            _manifest_component(
                name=name,
                version=version,
                package_type="gem",
                root=root,
                path=path,
                license=_short_license(license_value),
                confidence=CONFIDENCE_TEXTUAL_GEMSPEC,
                method=Method.INFERRED,
                notes=(
                    "name and version were read textually from a Ruby gemspec; "
                    "the file was not executed, so verify against 'gem list' if possible"
                ),
            )
        )


def _collect_cargo(
    root: Path,
    files: list[Path],
    result: CollectorResult,
    deadline: Deadline | None = None,
) -> None:
    for path in _iter_paths(files, deadline, result):
        if path.name != "Cargo.lock":
            continue

        read = read_text_bounded(path)
        if read.truncated:
            result.truncated.append(relative_posix(root, path))
        try:
            payload = tomllib.loads(read.text)
        except tomllib.TOMLDecodeError:
            result.warnings.append(f"Cargo.lock is not valid TOML: {relative_posix(root, path)}")
            continue
        packages = payload.get("package")
        if not isinstance(packages, list):
            result.warnings.append(f"Cargo.lock has no package array: {relative_posix(root, path)}")
            continue

        for package in packages:
            if not isinstance(package, dict):
                continue
            name = package.get("name")
            version = package.get("version")
            if not isinstance(name, str) or not isinstance(version, str):
                result.warnings.append(
                    f"Cargo.lock entry without name/version in {relative_posix(root, path)}"
                )
                continue
            license_value = package.get("license")
            result.components.append(
                _manifest_component(
                    name=name,
                    version=version,
                    package_type="cargo",
                    root=root,
                    path=path,
                    license=_short_license(license_value)
                    if isinstance(license_value, str)
                    else None,
                )
            )


def _collect_go_mod(
    root: Path,
    files: list[Path],
    result: CollectorResult,
    deadline: Deadline | None = None,
) -> None:
    for path in _iter_paths(files, deadline, result):
        if path.name != "go.mod":
            continue

        read = read_text_bounded(path)
        if read.truncated:
            result.truncated.append(relative_posix(root, path))

        in_block = False
        for number, raw in enumerate(read.text.splitlines(), start=1):
            line = raw.split("//", 1)[0].rstrip()
            if not line.strip():
                continue
            if in_block:
                if _GO_BLOCK_END.match(line):
                    in_block = False
                    continue
                match = _GO_REQUIRE_BLOCK_LINE.match(line)
            elif _GO_REQUIRE_BLOCK_START.match(line):
                in_block = True
                continue
            else:
                match = _GO_REQUIRE_SINGLE.match(line)

            if match is None:
                continue
            result.components.append(
                package_db_component(
                    name=match.group("module"),
                    version=match.group("version"),
                    package_type="golang",
                    root=root,
                    path=path,
                    line=number,
                    signed=False,
                )
            )


def _decode_go_cache_path(encoded: str) -> str:
    """Decode the Go module cache's ``!x`` escaping for uppercase letters."""
    decoded: list[str] = []
    index = 0
    while index < len(encoded):
        character = encoded[index]
        if character == "!" and index + 1 < len(encoded):
            decoded.append(encoded[index + 1].upper())
            index += 2
        else:
            decoded.append(character)
            index += 1
    return "".join(decoded)


def _go_cache_modules(
    root: Path,
    files: list[Path],
    deadline: Deadline | None = None,
) -> dict[tuple[str, str], Path]:
    """Map (module, version) to the cache directory, deterministically."""
    found: dict[tuple[str, str], Path] = {}
    for path in files:
        if deadline is not None and deadline.expired():
            return found
        parts = _relative_parts(root, path)
        for index in range(len(parts) - 1):
            if parts[index] != "pkg" or parts[index + 1] != "mod":
                continue
            tail = parts[index + 2 :]
            for offset, part in enumerate(tail):
                if "@" not in part or part.startswith("@"):
                    continue
                module_part, _, version_part = part.partition("@")
                module = "/".join((*tail[:offset], module_part))
                if not module or not version_part.startswith("v"):
                    continue
                key = (_decode_go_cache_path(module), _decode_go_cache_path(version_part))
                directory = root.joinpath(*parts[: index + 2 + offset + 1])
                found.setdefault(key, directory)
                break
            break
    return found


def _collect_go_cache(
    root: Path,
    files: list[Path],
    result: CollectorResult,
    deadline: Deadline | None = None,
) -> None:
    modules = _go_cache_modules(root, files, deadline)
    if deadline is not None and deadline.expired():
        result.mark_incomplete(deadline)
        return
    for (module, version), directory in modules.items():
        if deadline is not None and deadline.expired():
            result.mark_incomplete(deadline)
            return
        result.components.append(
            _manifest_component(
                name=module,
                version=version,
                package_type="golang",
                root=root,
                path=directory,
                confidence=CONFIDENCE_MODULE_CACHE,
                method=Method.INFERRED,
                notes=(
                    "module name and version were inferred from a directory in the Go module "
                    "cache; no manifest was read"
                ),
            )
        )


def collect_languages(
    root: Path,
    *,
    max_files: int = MAX_FILES_PER_SCAN,
    deadline: Deadline | None = None,
) -> CollectorResult:
    """Collect components from pip, npm, gem, Cargo.lock, and Go metadata under *root*."""
    root = root.resolve(strict=False)
    walk = walk_files(root, max_files=max_files, deadline=deadline)
    result = CollectorResult(source="languages", skipped=list(walk.skipped))
    if walk.timed_out:
        if deadline is not None:
            result.mark_incomplete(deadline)
        return result

    _collect_pip(root, walk.files, result, deadline)
    if not result.incomplete:
        _collect_npm(root, walk.files, result, deadline)
    if not result.incomplete:
        _collect_gem(root, walk.files, result, deadline)
    if not result.incomplete:
        _collect_cargo(root, walk.files, result, deadline)
    if not result.incomplete:
        _collect_go_mod(root, walk.files, result, deadline)
    if not result.incomplete:
        _collect_go_cache(root, walk.files, result, deadline)
    result.components = dedupe_components(result.components)
    return result
