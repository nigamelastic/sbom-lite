"""Version metadata must stay in sync across packaging, runtime, and citation."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from sbom_lite import __version__

ROOT = Path(__file__).resolve().parents[1]


def _citation_field(name: str) -> str:
    text = (ROOT / "CITATION.cff").read_text(encoding="utf-8")
    match = re.search(rf"^{re.escape(name)}:\s*[\"']?([^\"'\s]+)", text, re.MULTILINE)
    assert match, f"CITATION.cff has no {name} field"
    return match.group(1)


def test_package_runtime_and_citation_versions_agree() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))

    assert project["project"]["version"] == __version__ == _citation_field("version")


def test_citation_release_date_matches_latest_changelog_release() -> None:
    version = _citation_field("version")
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    match = re.search(
        rf"^## \[{re.escape(version)}\] - (\d{{4}}-\d{{2}}-\d{{2}})$",
        changelog,
        re.MULTILINE,
    )

    assert match is not None, f"CHANGELOG.md has no dated entry for {version}"
    assert _citation_field("date-released") == match.group(1)
