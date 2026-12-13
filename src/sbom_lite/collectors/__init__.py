"""Collectors: modules that read one source of component information."""

from __future__ import annotations

from sbom_lite.collectors.base import (
    CollectorResult,
    dedupe_components,
    dedupe_skips,
    file_evidence,
)
from sbom_lite.collectors.container import collect_container
from sbom_lite.collectors.languages import collect_languages
from sbom_lite.collectors.linux import collect_apk, collect_dpkg, collect_linux, collect_rpm
from sbom_lite.collectors.native import (
    collect_homebrew,
    collect_native,
    collect_nix,
)

__all__ = [
    "CollectorResult",
    "collect_apk",
    "collect_container",
    "collect_dpkg",
    "collect_homebrew",
    "collect_languages",
    "collect_linux",
    "collect_native",
    "collect_nix",
    "collect_rpm",
    "dedupe_components",
    "dedupe_skips",
    "file_evidence",
]
