#!/usr/bin/env python3
"""Inspect a built wheel and sdist for files that must never be published.

The check is deliberately about packaging hygiene, not about proving that every file is safe: the
source tree is covered by the secret scan and the pytest guard. This catches build-backend
mistakes that copy caches, virtualenvs, local environment files, keys, or scan outputs into the
artefacts.
"""

from __future__ import annotations

import argparse
import fnmatch
import sys
import tarfile
import zipfile
from pathlib import Path

FORBIDDEN_PARTS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".hypothesis",
        ".tox",
        ".nox",
        "htmlcov",
        "scans",
        "out",
    }
)
FORBIDDEN_NAMES = frozenset(
    {
        ".coverage",
        ".env",
        "id_rsa",
        "id_dsa",
        "id_ecdsa",
        "id_ed25519",
    }
)
FORBIDDEN_GLOBS = (
    ".env.*",
    ".coverage.*",
    "*.pyc",
    "*.pyo",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.whl",
    "*.egg-info",
)


def _forbidden(relative: Path) -> str | None:
    for part in relative.parts:
        if part in FORBIDDEN_PARTS:
            return f"forbidden path component {part!r}"
        if part in FORBIDDEN_NAMES:
            return f"forbidden file name {part!r}"
        for pattern in FORBIDDEN_GLOBS:
            if fnmatch.fnmatch(part, pattern):
                return f"matches forbidden pattern {pattern!r}"
    return None


def check_wheel(path: Path) -> list[str]:
    """Return problems found in *path*, a built wheel."""
    errors: list[str] = []
    with zipfile.ZipFile(path) as archive:
        members = [name for name in archive.namelist() if not name.endswith("/")]
        if not members:
            return [f"{path.name}: wheel is empty"]
        for name in members:
            root = name.split("/", 1)[0]
            if not (
                root == "sbom_lite"
                or (root.startswith("sbom_lite-") and root.endswith(".dist-info"))
            ):
                errors.append(f"{path.name}: unexpected member {name!r}")
            problem = _forbidden(Path(name))
            if problem is not None:
                errors.append(f"{path.name}: {name}: {problem}")
    return errors


def _sdist_relative(name: str) -> Path | None:
    parts = Path(name).parts
    if len(parts) <= 1:
        return None
    return Path(*parts[1:])


def check_sdist(path: Path) -> list[str]:
    """Return problems found in *path*, a built source distribution."""
    errors: list[str] = []
    with tarfile.open(path) as archive:
        members = [member for member in archive.getmembers() if member.isfile()]
        if not members:
            return [f"{path.name}: sdist is empty"]

        roots = {Path(member.name).parts[0] for member in members if Path(member.name).parts}
        if len(roots) != 1:
            errors.append(f"{path.name}: expected one top-level directory, found {sorted(roots)}")

        relative_names: set[Path] = set()
        for member in members:
            relative = _sdist_relative(member.name)
            if relative is None:
                continue
            relative_names.add(relative)
            problem = _forbidden(relative)
            if problem is not None:
                errors.append(f"{path.name}: {member.name}: {problem}")

        for required in (Path("pyproject.toml"), Path("src/sbom_lite/__init__.py")):
            if required not in relative_names:
                errors.append(f"{path.name}: missing required file {required.as_posix()!r}")
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dist", type=Path, help="directory containing one wheel and one sdist")
    args = parser.parse_args(argv)

    wheels = sorted(args.dist.glob("*.whl"))
    sdists = sorted(args.dist.glob("*.tar.gz"))
    if len(wheels) != 1:
        print(
            f"error: expected exactly one wheel in {args.dist}, found {len(wheels)}",
            file=sys.stderr,
        )
        return 1
    if len(sdists) != 1:
        print(
            f"error: expected exactly one sdist in {args.dist}, found {len(sdists)}",
            file=sys.stderr,
        )
        return 1

    errors = check_wheel(wheels[0]) + check_sdist(sdists[0])
    if errors:
        for error in errors:
            print(f"error: {error}", file=sys.stderr)
        return 1

    print(
        f"artifacts ok: {wheels[0].name} ({wheels[0].stat().st_size} bytes), "
        f"{sdists[0].name} ({sdists[0].stat().st_size} bytes)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
