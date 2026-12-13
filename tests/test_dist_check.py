"""Tests for the release-artifact checker used by the package build job."""

from __future__ import annotations

import tarfile
import zipfile
from pathlib import Path

from tools.check_dist import check_sdist, check_wheel


def _wheel(path: Path, members: dict[str, str]) -> Path:
    with zipfile.ZipFile(path, "w") as archive:
        for name, content in members.items():
            archive.writestr(name, content)
    return path


def _sdist(path: Path, files: dict[str, str]) -> Path:
    source = path.parent / "source"
    for name, content in files.items():
        target = source / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    with tarfile.open(path, "w:gz") as archive:
        archive.add(source / "synthetic-1.0", arcname="synthetic-1.0")
    return path


def test_wheel_accepts_package_and_dist_info(tmp_path: Path) -> None:
    wheel = _wheel(
        tmp_path / "ok.whl",
        {
            "sbom_lite/__init__.py": "",
            "sbom_lite-1.0.dist-info/METADATA": "Name: sbom-lite\n",
        },
    )

    assert check_wheel(wheel) == []


def test_wheel_rejects_unexpected_members(tmp_path: Path) -> None:
    wheel = _wheel(tmp_path / "bad.whl", {"tests/leak.py": "print('leak')"})

    errors = check_wheel(wheel)

    assert any("unexpected member" in error for error in errors)


def test_sdist_rejects_caches_and_environment_files(tmp_path: Path) -> None:
    sdist = _sdist(
        tmp_path / "bad.tar.gz",
        {
            "synthetic-1.0/pyproject.toml": "",
            "synthetic-1.0/src/sbom_lite/__init__.py": "",
            "synthetic-1.0/.venv/secret": "",
            "synthetic-1.0/tests/__pycache__/cached.pyc": "",
        },
    )

    errors = check_sdist(sdist)

    assert any(".venv" in error for error in errors)
    assert any("__pycache__" in error for error in errors)


def test_sdist_accepts_a_normal_tree(tmp_path: Path) -> None:
    sdist = _sdist(
        tmp_path / "ok.tar.gz",
        {
            "synthetic-1.0/pyproject.toml": "",
            "synthetic-1.0/src/sbom_lite/__init__.py": "",
            "synthetic-1.0/docs/index.md": "",
        },
    )

    assert check_sdist(sdist) == []
