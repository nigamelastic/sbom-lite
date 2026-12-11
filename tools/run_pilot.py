#!/usr/bin/env python3
"""Generate the synthetic pilot corpus, measure precision/recall, and write docs/pilot.md."""

from __future__ import annotations

import argparse
import subprocess
import tempfile
from pathlib import Path

from sbom_lite import __version__
from sbom_lite.pilot import SCAN_CEILING_SECONDS, render_report, run_pilot


def _commit() -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"],
            text=True,
            stderr=subprocess.DEVNULL,
        ).strip()
    except (OSError, subprocess.CalledProcessError):
        return "working-tree"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apps", type=int, default=20, help="number of synthetic apps")
    parser.add_argument(
        "--report",
        type=Path,
        default=Path("docs/pilot.md"),
        help="Markdown report path",
    )
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="sbom-lite-pilot-") as temporary:
        report = run_pilot(Path(temporary), app_count=args.apps)

    rendered = render_report(report, version=__version__, commit=_commit())
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(rendered, encoding="utf-8")
    print(
        f"apps={report.app_count} expected={report.expected} predicted={report.predicted} "
        f"precision={report.overall.precision!r} recall={report.overall.recall!r}"
    )
    print(f"scan_seconds={report.scan_seconds:.3f} ceiling_seconds={SCAN_CEILING_SECONDS:g}")
    print(f"wrote {args.report}")


if __name__ == "__main__":
    main()
