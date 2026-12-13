"""Synthetic pilot corpus and precision/recall measurement.

This module is a development harness, not part of a scan. It writes a deterministic corpus of
twenty small application trees, each with a known component list, then runs the real collectors and
identifiers over it.

The corpus deliberately uses only formats the tool claims to support. A perfect score therefore
measures regression, not field accuracy. `docs/pilot.md` records the results and the caveat.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from pathlib import Path

from sbom_lite import __version__
from sbom_lite.collectors.base import CollectorResult, dedupe_components
from sbom_lite.collectors.languages import collect_languages
from sbom_lite.collectors.linux import collect_linux
from sbom_lite.identifiers import collect_identifiers
from sbom_lite.indexer import ComponentIndex
from sbom_lite.models import Component, Method

PACKAGE_DB = "package_db"
INFERRED = "inferred"

# A deliberately generous ceiling: the 20-app corpus takes well under a second locally, so this
# catches order-of-magnitude regressions without failing on a slow shared CI runner.
SCAN_CEILING_SECONDS = 30.0

_EMPTY_INDEX = ComponentIndex.from_entries([], index_version="pilot")


@dataclass(frozen=True, slots=True)
class ExpectedComponent:
    """One component the corpus author put into an app."""

    package_type: str
    name: str
    version: str
    method: str


@dataclass(frozen=True, slots=True)
class AppTruth:
    """A generated app and the components it is expected to yield."""

    name: str
    root: Path
    components: tuple[ExpectedComponent, ...]


@dataclass(slots=True)
class Counts:
    """Confusion-matrix counts for one scope."""

    true_positives: int = 0
    false_positives: int = 0
    false_negatives: int = 0

    @property
    def precision(self) -> float | None:
        denominator = self.true_positives + self.false_positives
        return None if denominator == 0 else self.true_positives / denominator

    @property
    def recall(self) -> float | None:
        denominator = self.true_positives + self.false_negatives
        return None if denominator == 0 else self.true_positives / denominator


@dataclass(slots=True)
class PilotReport:
    """Aggregated results for the generated corpus."""

    app_count: int
    expected: int
    predicted: int
    overall: Counts
    by_method: dict[str, Counts]
    by_package_type: dict[str, Counts]
    scan_seconds: float = 0.0


def _write(root: Path, relative: str, text: str) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _write_bytes(root: Path, relative: str, payload: bytes) -> None:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(payload)


def _generate_app(destination: Path, index: int) -> AppTruth:
    app = f"app{index:02d}"
    root = destination / app

    _write(
        root,
        "var/lib/dpkg/status",
        f"""Package: {app}-deb-core
Status: install ok installed
Architecture: amd64
Version: 1.{index}.0
License: MIT
Description: Synthetic pilot package

Package: {app}-deb-extra
Status: install ok installed
Architecture: amd64
Version: 2.{index}.1
Description: Synthetic pilot package
""",
    )
    _write(
        root,
        "lib/apk/db/installed",
        f"""C:Q1{app}
P:{app}-apk
V:3.{index}.0
A:x86_64
L:MIT
""",
    )
    _write(
        root,
        f"site-packages/{app}_pip-1.{index}.2.dist-info/METADATA",
        f"""Metadata-Version: 2.1
Name: {app}-pip
Version: 1.{index}.2
License: MIT
Summary: Synthetic pilot package
""",
    )
    _write(
        root,
        f"node_modules/{app}-npm/package.json",
        f"""{{"name": "{app}-npm", "version": "2.{index}.0", "license": "MIT"}}
""",
    )
    _write(
        root,
        f"gems/specifications/{app}-gem-4.{index}.0.gemspec",
        f"""Gem::Specification.new do |spec|
  spec.name = "{app}-gem"
  spec.version = "4.{index}.0"
  spec.license = "MIT"
end
""",
    )
    _write(
        root,
        "Cargo.lock",
        f"""version = 3

[[package]]
name = "{app}-cargo"
version = "0.{index}.1"
license = "MIT"
""",
    )
    _write(
        root,
        "go.mod",
        f"""module example.invalid/{app}

go 1.22

require example.invalid/{app}/dep v0.{index}.0
""",
    )
    _write(root, f"opt/lib/lib{app}-native.so.1.{index}.3", "Synthetic shared library.\n")
    _write(
        root,
        f"opt/app/{app}-archive-3.{index}.4.jar",
        "Synthetic archive placeholder; never extracted or executed.\n",
    )
    _write_bytes(
        root,
        f"opt/app/{app}.bin",
        f"\x7fELF\x00lib{app}-embedded-4.{index}.5.so\x00".encode("ascii"),
    )
    # A text file that looks tempting but carries no versioned filename and has no NUL byte.
    _write(root, "opt/app/NOTICE.txt", "Synthetic notice; libdecoy-9.9.9 is not a component.\n")

    components = (
        ExpectedComponent("deb", f"{app}-deb-core", f"1.{index}.0", PACKAGE_DB),
        ExpectedComponent("deb", f"{app}-deb-extra", f"2.{index}.1", PACKAGE_DB),
        ExpectedComponent("apk", f"{app}-apk", f"3.{index}.0", PACKAGE_DB),
        ExpectedComponent("pypi", f"{app}-pip", f"1.{index}.2", PACKAGE_DB),
        ExpectedComponent("npm", f"{app}-npm", f"2.{index}.0", PACKAGE_DB),
        ExpectedComponent("gem", f"{app}-gem", f"4.{index}.0", INFERRED),
        ExpectedComponent("cargo", f"{app}-cargo", f"0.{index}.1", PACKAGE_DB),
        ExpectedComponent("golang", f"example.invalid/{app}/dep", f"v0.{index}.0", PACKAGE_DB),
        ExpectedComponent("generic", f"{app}-native", f"1.{index}.3", INFERRED),
        ExpectedComponent("generic", f"{app}-archive", f"3.{index}.4", INFERRED),
        ExpectedComponent("generic", f"{app}-embedded", f"4.{index}.5", INFERRED),
    )
    return AppTruth(name=app, root=root, components=components)


def generate_corpus(destination: Path, *, app_count: int = 20) -> list[AppTruth]:
    """Write a deterministic synthetic corpus and return its ground truth."""
    if app_count < 1:
        raise ValueError("app_count must be at least 1")
    destination.mkdir(parents=True, exist_ok=True)
    return [_generate_app(destination, index) for index in range(1, app_count + 1)]


def _identity(component: Component) -> tuple[str, str, str]:
    return (component.package_type, component.name.casefold(), component.version or "")


def _expected_identity(component: ExpectedComponent) -> tuple[str, str, str]:
    return (component.package_type, component.name.casefold(), component.version)


def scan_app(root: Path) -> list[Component]:
    """Run the production collectors and identifiers over one generated app."""
    result = CollectorResult(source="pilot")
    result.extend(collect_linux(root))
    result.extend(collect_languages(root))
    result.extend(collect_identifiers(root, index=_EMPTY_INDEX))
    return dedupe_components(result.components)


def _method_bucket(component: Component) -> str:
    if component.method in {Method.HASH_INDEX, Method.INFERRED}:
        return INFERRED
    return PACKAGE_DB


def evaluate(truth: list[AppTruth]) -> PilotReport:
    """Compare the pipeline against the corpus ground truth."""
    overall = Counts()
    by_method: dict[str, Counts] = {PACKAGE_DB: Counts(), INFERRED: Counts()}
    by_package_type: dict[str, Counts] = {}
    expected_total = 0
    predicted_total = 0

    for app in truth:
        expected = {_expected_identity(component): component.method for component in app.components}
        predicted = {_identity(component): component for component in scan_app(app.root)}
        expected_total += len(expected)
        predicted_total += len(predicted)

        for key, method in expected.items():
            scope = by_method.setdefault(method, Counts())
            type_scope = by_package_type.setdefault(key[0], Counts())
            if key in predicted:
                overall.true_positives += 1
                scope.true_positives += 1
                type_scope.true_positives += 1
            else:
                overall.false_negatives += 1
                scope.false_negatives += 1
                type_scope.false_negatives += 1

        for key, component in predicted.items():
            if key in expected:
                continue
            method = _method_bucket(component)
            overall.false_positives += 1
            by_method.setdefault(method, Counts()).false_positives += 1
            by_package_type.setdefault(key[0], Counts()).false_positives += 1

    return PilotReport(
        app_count=len(truth),
        expected=expected_total,
        predicted=predicted_total,
        overall=overall,
        by_method=by_method,
        by_package_type=by_package_type,
    )


def _rate(value: float | None) -> str:
    return "n/a" if value is None else f"{value:.3f}"


def _table_row(scope: str, counts: Counts) -> str:
    return (
        f"| {scope} | {counts.true_positives} | {counts.false_positives} | "
        f"{counts.false_negatives} | {_rate(counts.precision)} | {_rate(counts.recall)} |"
    )


def render_report(
    report: PilotReport,
    *,
    version: str = __version__,
    commit: str = "working-tree",
) -> str:
    """Render the pilot result as Markdown."""
    lines = [
        "# Pilot: synthetic corpus",
        "",
        "This page covers the generated regression corpus. A field pilot on two real container",
        "images is in [`pilot-field.md`](pilot-field.md).",
        "",
        f"- Tool version: `{version}`",
        f"- Commit: `{commit}`",
        f"- Apps: {report.app_count}",
        f"- Expected components: {report.expected}",
        f"- Predicted component identities: {report.predicted}",
        f"- Scan time: {report.scan_seconds:.3f} s (ceiling {SCAN_CEILING_SECONDS:g} s)",
        "",
        "## Results",
        "",
        "| Scope | TP | FP | FN | Precision | Recall |",
        "|---|---:|---:|---:|---:|---:|",
        _table_row("Overall", report.overall),
        _table_row("Package DB (confirmed)", report.by_method.get(PACKAGE_DB, Counts())),
        _table_row("Inferred / hash", report.by_method.get(INFERRED, Counts())),
        "",
        "## By package type",
        "",
        "| Type | TP | FP | FN | Precision | Recall |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for package_type in sorted(report.by_package_type):
        lines.append(_table_row(package_type, report.by_package_type[package_type]))

    lines.extend(
        [
            "",
            "## Method",
            "",
            "Each app contains two dpkg packages, one apk package, one pip package, one npm",
            "package, one gem, one Cargo package, one Go dependency, one versioned shared library,",
            "one versioned archive, and one binary with an embedded library version string.",
            "Ground truth is written by `tools/run_pilot.py`; the scan runs the real collectors",
            "and identifiers with an empty hash index.",
            "",
            "## Limitations",
            "",
            "- The corpus is **synthetic**, not field data. It is generated to use formats the",
            "  tool supports, so a perfect score measures regression, not real-world accuracy.",
            "- It does not include stripped binaries, statically linked libraries, renamed",
            "  vendors, or container layers. Those are measured separately or remain known gaps.",
            "- The results are not a certification and must not be quoted as one.",
            "- The scan-time ceiling is a regression guard, not a performance claim; shared CI",
            "  runners are slower and noisier than a workstation.",
            "",
            "## Reproduce",
            "",
            "```bash",
            "python tools/run_pilot.py",
            "```",
            "",
        ]
    )
    return "\n".join(lines)


def run_pilot(destination: Path, *, app_count: int = 20) -> PilotReport:
    """Generate the corpus and evaluate the pipeline in one call."""
    truth = generate_corpus(destination, app_count=app_count)
    started = time.perf_counter()
    report = evaluate(truth)
    report.scan_seconds = time.perf_counter() - started
    return report
