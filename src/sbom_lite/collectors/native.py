"""Collectors for native package managers: Homebrew and Nix.

Both read file names and small receipts, never a package manager. The scan root is the reference
point, so a root filesystem has its Cellar and store where the real system does, and a container
layer is read the same way.

Honesty rules:

* A Homebrew ``INSTALL_RECEIPT.json`` is an unsigned receipt, not a signed database. It caps at
  confidence ``0.9`` and method ``package_db``.
* A Homebrew version directory without a readable receipt, and every Nix store path, is a guess
  from a name. It uses method ``inferred`` at confidence ``0.8`` and carries a note saying so.

Nix store paths are encoded as ``<32-character hash>-<name>-<version>``. The hash is not checked
against anything; it only proves the path came from a store naming scheme.
"""

from __future__ import annotations

import json
from collections.abc import Iterator
from pathlib import Path

from sbom_lite.collectors.base import (
    CollectorResult,
    dedupe_components,
    file_evidence,
    package_db_component,
)
from sbom_lite.models import Component, Method, build_purl
from sbom_lite.safefs import Deadline, is_within, read_text_bounded, relative_posix, safe_path

_HOMEBREW_CELLARS: tuple[tuple[str, ...], ...] = (
    ("opt", "homebrew", "Cellar"),
    ("usr", "local", "Cellar"),
    ("home", "linuxbrew", ".linuxbrew", "Cellar"),
)
_NIX_STORE = ("nix", "store")
_RECEIPT = "INSTALL_RECEIPT.json"

#: Nix base32 alphabet. It deliberately omits e, o, u, and t.
_NIX_HASH_CHARS = frozenset("0123456789abcdfghijklmnpqrsvwxyz")
_NIX_OUTPUT_SUFFIXES = (
    "-source",
    "-doc",
    "-man",
    "-dev",
    "-info",
    "-terminfo",
    "-debug",
)

CONFIDENCE_BREW_RECEIPT = 0.9
CONFIDENCE_INFERRED = 0.8


def _safe_identity(name: str, version: str) -> bool:
    """Reject names that the models would refuse, without raising mid-scan."""
    if not name or not version or name.startswith(".") or version.startswith("."):
        return False
    if len(name) > 512 or len(version) > 256:
        return False
    return not any(character in f"{name}{version}" for character in "\x00\n\r\t")


def _iter_children(
    path: Path,
    result: CollectorResult,
    deadline: Deadline | None,
    root: Path,
) -> Iterator[Path]:
    """Yield directory children in sorted order, stopping honestly at the deadline."""
    try:
        children = sorted(path.iterdir(), key=lambda item: item.name)
    except OSError as exc:
        shown = relative_posix(root, path)
        result.warnings.append(f"could not list {shown}: {exc.strerror or exc}")
        return

    for child in children:
        if deadline is not None and deadline.expired():
            result.mark_incomplete(deadline.reason)
            return
        if not is_within(root, child):
            result.warnings.append(f"skipped {child.name}: symlink escapes the scan root")
            continue
        yield child


def _homebrew_component(
    root: Path,
    *,
    package: str,
    version: str,
    version_dir: Path,
    signed: bool,
    result: CollectorResult,
) -> Component | None:
    receipt = version_dir / _RECEIPT
    if receipt.is_file():
        read = read_text_bounded(receipt)
        if read.truncated:
            result.warnings.append(
                f"{relative_posix(root, receipt)} exceeded the 8 MiB read limit; "
                "used the Cellar directory name instead"
            )
        else:
            try:
                payload = json.loads(read.text)
            except json.JSONDecodeError:
                result.warnings.append(
                    f"{relative_posix(root, receipt)} is not valid JSON; "
                    "used the Cellar directory name instead"
                )
            else:
                if isinstance(payload, dict):
                    return package_db_component(
                        name=package,
                        version=version,
                        package_type="brew",
                        root=root,
                        path=receipt,
                        line=1,
                        signed=signed,
                    )
                result.warnings.append(
                    f"{relative_posix(root, receipt)} is not a JSON object; "
                    "used the Cellar directory name instead"
                )

    return Component(
        name=package,
        version=version,
        package_type="brew",
        confidence=CONFIDENCE_INFERRED,
        method=Method.INFERRED,
        evidence=[file_evidence(root, version_dir)],
        notes=(
            "Homebrew Cellar directory name gives the package and version; "
            "no installation receipt was read."
        ),
    )


def collect_homebrew(
    root: Path,
    *,
    signed: bool = False,
    deadline: Deadline | None = None,
) -> CollectorResult:
    """Collect Homebrew formulae from a ``Cellar`` directory.

    All three common prefixes are checked so a root filesystem, an Apple Silicon install, and a
    Linuxbrew install are covered without configuration.
    """
    result = CollectorResult(source="homebrew")
    root = root.resolve(strict=False)

    for parts in _HOMEBREW_CELLARS:
        cellar = safe_path(root, *parts)
        if cellar is None or not cellar.is_dir():
            continue

        for package_dir in _iter_children(cellar, result, deadline, root):
            if not package_dir.is_dir() or package_dir.name.startswith("."):
                continue
            for version_dir in _iter_children(package_dir, result, deadline, root):
                if not version_dir.is_dir():
                    continue
                if not _safe_identity(package_dir.name, version_dir.name):
                    continue
                component = _homebrew_component(
                    root,
                    package=package_dir.name,
                    version=version_dir.name,
                    version_dir=version_dir,
                    signed=signed,
                    result=result,
                )
                if component is not None:
                    result.components.append(component)
            if result.incomplete:
                break
        if result.incomplete:
            break

    result.components = dedupe_components(result.components)
    return result


def _parse_nix_store_name(entry: str) -> tuple[str, str] | None:
    """Split ``<hash>-<name>-<version>`` into a name and version, or return ``None``."""
    if entry.endswith(".drv") or entry.endswith(_NIX_OUTPUT_SUFFIXES):
        return None

    hash_part, separator, rest = entry.partition("-")
    if (
        not separator
        or len(hash_part) != 32
        or any(character not in _NIX_HASH_CHARS for character in hash_part)
    ):
        return None

    parts = rest.split("-")
    for index in range(1, len(parts)):
        if parts[index][:1].isdigit():
            name = "-".join(parts[:index])
            version = "-".join(parts[index:])
            return (name, version) if _safe_identity(name, version) else None
    return None


def collect_nix(root: Path, *, deadline: Deadline | None = None) -> CollectorResult:
    """Collect components from ``nix/store`` path names.

    The store database is deliberately not decoded. Path names are enough to identify a component
    at low confidence, and they cannot be silently wrong about a file that is not present.
    """
    result = CollectorResult(source="nix")
    root = root.resolve(strict=False)
    store = safe_path(root, *_NIX_STORE)
    if store is None or not store.is_dir():
        return result

    for entry in _iter_children(store, result, deadline, root):
        if not entry.is_dir():
            continue
        parsed = _parse_nix_store_name(entry.name)
        if parsed is None:
            continue
        name, version = parsed
        result.components.append(
            Component(
                name=name,
                version=version,
                purl=f"{build_purl(name, version, 'generic')}?distro=nix",
                package_type="generic",
                confidence=CONFIDENCE_INFERRED,
                method=Method.INFERRED,
                evidence=[file_evidence(root, entry)],
                notes=(
                    "Nix store path name encodes a name and version; no signed manifest was read."
                ),
            )
        )

    result.components = dedupe_components(result.components)
    return result


def collect_native(
    root: Path,
    *,
    signed: bool = False,
    deadline: Deadline | None = None,
) -> CollectorResult:
    """Run the Homebrew and Nix collectors and merge the results deterministically."""
    merged = CollectorResult(source="native")

    merged.extend(collect_homebrew(root, signed=signed, deadline=deadline))
    if deadline is not None and deadline.expired():
        merged.mark_incomplete(deadline.reason)
    else:
        merged.extend(collect_nix(root, deadline=deadline))
        if deadline is not None and deadline.expired():
            merged.mark_incomplete(deadline.reason)

    merged.components = dedupe_components(merged.components)
    return merged
