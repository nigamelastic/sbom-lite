"""Command-line interface for sbom-lite.

Exit codes, matching ``SPEC.md`` §8:

* ``0`` success
* ``1`` permission or read error
* ``2`` invalid format or usage
* ``3`` unsafe path attempt (for example, asking to write the SBOM inside the scanned tree)
* ``4`` scan or index build incomplete because the time budget or file limit was reached
"""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import typer

from sbom_lite import __version__
from sbom_lite.collectors import (
    CollectorResult,
    collect_container,
    collect_languages,
    collect_linux,
    collect_native,
    dedupe_components,
    dedupe_skips,
)
from sbom_lite.exporters.cyclonedx import render_cyclonedx
from sbom_lite.exporters.diff import SbomFormatError, diff_files, load_scan_status
from sbom_lite.exporters.spdx import render_spdx
from sbom_lite.identifiers import collect_identifiers
from sbom_lite.index_build import (
    IndexBuildError,
    IndexBuildTimeoutError,
    IndexProgress,
    build_index,
)
from sbom_lite.indexer import ComponentIndex, IndexFormatError, load_index
from sbom_lite.models import Component, ScanStatus
from sbom_lite.redact import redact
from sbom_lite.review import load_review_items, render_review
from sbom_lite.safefs import MAX_SCAN_SECONDS, Deadline
from sbom_lite.safety.read_guard import ReadOnlyViolation, read_only_guard

EXIT_OK = 0
EXIT_READ_ERROR = 1
EXIT_USAGE = 2
EXIT_UNSAFE_PATH = 3
EXIT_INCOMPLETE = 4

_FORMATS = frozenset({"cyclonedx", "spdx"})

app = typer.Typer(
    add_completion=False,
    no_args_is_help=False,
    invoke_without_command=True,
    help="Read-only SBOM generation for software without source, build files, or an SBOM.",
)

index_app = typer.Typer(
    no_args_is_help=True,
    help="Build a local component index from versioned artefacts.",
)
app.add_typer(index_app, name="index")


def _collect(
    root: Path,
    index: ComponentIndex | None = None,
    *,
    deadline: Deadline | None = None,
) -> CollectorResult:
    merged = CollectorResult(source="scan")
    phases: tuple[Callable[[], CollectorResult], ...] = (
        lambda: collect_linux(root, deadline=deadline),
        lambda: collect_native(root, deadline=deadline),
        lambda: collect_languages(root, deadline=deadline),
        lambda: collect_identifiers(root, index=index, deadline=deadline),
    )
    for phase in phases:
        if deadline is not None and deadline.expired():
            merged.mark_incomplete(deadline.reason)
            break
        merged.extend(phase())
    merged.components = dedupe_components(merged.components)
    merged.skipped = dedupe_skips(merged.skipped)
    return merged


def _scan_status(result: CollectorResult, max_seconds: int) -> ScanStatus:
    return ScanStatus(
        complete=not result.incomplete,
        reason=result.incomplete_reason,
        skipped=len(result.skipped),
        truncated=len(result.truncated),
        max_seconds=max_seconds,
    )


def _report_summary(result: CollectorResult) -> None:
    if result.truncated:
        typer.echo(
            f"warning: {len(result.truncated)} file(s) were truncated at the 8 MiB read limit",
            err=True,
        )
    if result.skipped:
        typer.echo(f"note: {len(result.skipped)} path(s) were skipped", err=True)
    for warning in result.warnings:
        typer.echo(f"warning: {redact(warning)}", err=True)


def _render(
    components: list[Component],
    output_format: str,
    timestamp: datetime | None,
    status: ScanStatus,
) -> str:
    if output_format == "cyclonedx":
        return render_cyclonedx(components, timestamp=timestamp, status=status)
    return render_spdx(components, timestamp=timestamp, status=status)


def _write(rendered: str, output: Path | None) -> None:
    if output is None:
        typer.echo(rendered, nl=False)
    else:
        output.write_text(rendered, encoding="utf-8")


@app.callback()
def main(
    ctx: typer.Context,
    version: Annotated[
        bool,
        typer.Option("--version", help="Show the version and exit.", is_eager=True),
    ] = False,
) -> None:
    """sbom-lite: know what's inside, even without the source code."""
    if version:
        typer.echo(f"sbom-lite {__version__}")
        raise typer.Exit(EXIT_OK)
    if ctx.invoked_subcommand is None:
        typer.echo(ctx.get_help())
        raise typer.Exit(EXIT_USAGE)


@app.command()
def scan(
    path: Annotated[Path, typer.Argument(help="Root of the tree to inventory.")],
    output_format: Annotated[
        str,
        typer.Option("--format", "-f", help="Output format: cyclonedx or spdx."),
    ] = "cyclonedx",
    out: Annotated[
        Path | None,
        typer.Option("--out", "-o", help="Write the SBOM here. Omit to print to stdout."),
    ] = None,
    diff: Annotated[
        Path | None,
        typer.Option("--diff", help="Compare against a previous SBOM and report changes."),
    ] = None,
    no_timestamps: Annotated[
        bool,
        typer.Option("--no-timestamps", help="Omit scan time for reproducible output."),
    ] = False,
    index: Annotated[
        Path | None,
        typer.Option("--index", help="Use a local index built by 'index build'."),
    ] = None,
    allow_network: Annotated[
        bool,
        typer.Option(
            "--allow-network",
            help="Reserved for opt-in enrichment. Not implemented in this version.",
        ),
    ] = False,
    max_seconds: Annotated[
        int,
        typer.Option(
            "--max-seconds",
            min=1,
            help="Stop after this many seconds and mark the scan incomplete (default 600).",
        ),
    ] = MAX_SCAN_SECONDS,
) -> None:
    """Inventory a filesystem tree and export an SBOM."""
    normalised_format = output_format.strip().lower()
    if normalised_format not in _FORMATS:
        typer.echo(
            f"error: unsupported format {output_format!r}; choose cyclonedx or spdx",
            err=True,
        )
        raise typer.Exit(EXIT_USAGE)
    if allow_network:
        typer.echo(
            "error: network enrichment is not implemented; sbom-lite never uses the network "
            "in this version",
            err=True,
        )
        raise typer.Exit(EXIT_USAGE)

    root = path.resolve()
    if not root.is_dir():
        typer.echo(f"error: scan target is not a readable directory: {path}", err=True)
        raise typer.Exit(EXIT_READ_ERROR)
    if diff is not None and out is None:
        typer.echo(
            "error: --diff needs a new SBOM to compare, so pass --out as well",
            err=True,
        )
        raise typer.Exit(EXIT_USAGE)

    custom_index: ComponentIndex | None = None
    if index is not None:
        try:
            custom_index = load_index(index.resolve())
        except IndexFormatError as exc:
            typer.echo(f"error: invalid index: {exc}", err=True)
            raise typer.Exit(EXIT_USAGE) from exc
        except OSError as exc:
            typer.echo(f"error: could not read the index: {exc}", err=True)
            raise typer.Exit(EXIT_READ_ERROR) from exc

    output = out.resolve() if out is not None else None
    timestamp = None if no_timestamps else datetime.now(UTC)
    deadline = Deadline(max_seconds)

    try:
        with read_only_guard(
            allowed_writes=[output] if output is not None else [],
            protected_roots=[root],
        ):
            result = _collect(root, custom_index, deadline=deadline)
            status = _scan_status(result, max_seconds)
            rendered = _render(result.components, normalised_format, timestamp, status)
            _write(rendered, output)

            if diff is not None:
                changes = diff_files(diff, output) if output is not None else None
                if changes is not None:
                    for warning in changes.warnings:
                        typer.echo(f"warning: {warning}", err=True)
                    typer.echo(f"diff: {changes.summary()}", err=True)
    except ReadOnlyViolation as exc:
        typer.echo(
            f"error: refusing an unsafe write: {exc}. The SBOM output must be outside the "
            f"scanned tree.",
            err=True,
        )
        raise typer.Exit(EXIT_UNSAFE_PATH) from exc
    except SbomFormatError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(EXIT_USAGE) from exc
    except OSError as exc:
        typer.echo(f"error: could not complete the scan: {exc}", err=True)
        raise typer.Exit(EXIT_READ_ERROR) from exc

    _report_summary(result)
    if output is not None:
        typer.echo(f"wrote {output}", err=True)
    if result.incomplete:
        raise typer.Exit(EXIT_INCOMPLETE)


@app.command()
def layers(
    layer_paths: Annotated[
        list[Path],
        typer.Argument(help="Layer directories in image order: base first, newest last."),
    ],
    output_format: Annotated[
        str,
        typer.Option("--format", "-f", help="Output format: cyclonedx or spdx."),
    ] = "cyclonedx",
    out: Annotated[
        Path | None,
        typer.Option("--out", "-o", help="Write the SBOM here. Omit to print to stdout."),
    ] = None,
    no_timestamps: Annotated[
        bool,
        typer.Option("--no-timestamps", help="Omit scan time for reproducible output."),
    ] = False,
    max_seconds: Annotated[
        int,
        typer.Option(
            "--max-seconds",
            min=1,
            help="Stop after this many seconds and mark the scan incomplete (default 600).",
        ),
    ] = MAX_SCAN_SECONDS,
) -> None:
    """Inventory pre-unpacked container layers, later layers taking precedence."""
    normalised_format = output_format.strip().lower()
    if normalised_format not in _FORMATS:
        typer.echo(
            f"error: unsupported format {output_format!r}; choose cyclonedx or spdx",
            err=True,
        )
        raise typer.Exit(EXIT_USAGE)

    roots: list[Path] = []
    for layer in layer_paths:
        root = layer.resolve()
        if not root.is_dir():
            typer.echo(f"error: container layer is not readable: {layer}", err=True)
            raise typer.Exit(EXIT_READ_ERROR)
        roots.append(root)

    output = out.resolve() if out is not None else None
    timestamp = None if no_timestamps else datetime.now(UTC)
    deadline = Deadline(max_seconds)

    try:
        with read_only_guard(
            allowed_writes=[output] if output is not None else [],
            protected_roots=roots,
        ):
            result = collect_container(roots, deadline=deadline)
            status = _scan_status(result, max_seconds)
            rendered = _render(result.components, normalised_format, timestamp, status)
            _write(rendered, output)
    except ReadOnlyViolation as exc:
        typer.echo(
            f"error: refusing an unsafe write: {exc}. The SBOM output must be outside every layer.",
            err=True,
        )
        raise typer.Exit(EXIT_UNSAFE_PATH) from exc
    except OSError as exc:
        typer.echo(f"error: could not read the layers: {exc}", err=True)
        raise typer.Exit(EXIT_READ_ERROR) from exc

    _report_summary(result)
    if output is not None:
        typer.echo(f"wrote {output}", err=True)
    if result.incomplete:
        raise typer.Exit(EXIT_INCOMPLETE)


@app.command()
def review(
    sbom: Annotated[Path, typer.Argument(help="CycloneDX or SPDX JSON file to review.")],
) -> None:
    """Explain low-confidence components in plain language."""
    try:
        items = load_review_items(sbom)
        status = load_scan_status(sbom)
    except SbomFormatError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(EXIT_USAGE) from exc
    except OSError as exc:
        typer.echo(f"error: could not read {sbom}: {exc}", err=True)
        raise typer.Exit(EXIT_READ_ERROR) from exc

    if status is not None and not status.complete:
        typer.echo(
            f"warning: this SBOM is incomplete ({status.reason or 'reason not recorded'}); "
            f"review may miss components",
            err=True,
        )
    typer.echo(render_review(items), nl=False)


@app.command("diff")
def diff_command(
    previous: Annotated[Path, typer.Argument(help="Older SBOM.")],
    current: Annotated[Path, typer.Argument(help="Newer SBOM.")],
) -> None:
    """Compare two SBOMs and list added, removed, and changed components."""
    try:
        result = diff_files(previous, current)
    except SbomFormatError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(EXIT_USAGE) from exc
    except OSError as exc:
        typer.echo(f"error: could not read an SBOM: {exc}", err=True)
        raise typer.Exit(EXIT_READ_ERROR) from exc

    typer.echo(result.summary())
    for warning in result.warnings:
        typer.echo(f"warning: {warning}", err=True)
    for item in result.added:
        typer.echo(f"  + {item.name} {item.version or '(unknown version)'}")
    for item in result.removed:
        typer.echo(f"  - {item.name} {item.version or '(unknown version)'}")
    for change in result.changed:
        typer.echo(
            f"  ~ {change.after.name} {change.before.version or '(unknown)'} -> "
            f"{change.after.version or '(unknown)'}"
        )


@index_app.command("build")
def index_build_command(
    source: Annotated[
        Path,
        typer.Option("--source", help="Directory containing versioned artefacts."),
    ],
    out: Annotated[
        Path,
        typer.Option("--out", help="Write the index JSON here."),
    ],
    manifest: Annotated[
        Path | None,
        typer.Option(
            "--manifest",
            help="JSON file mapping relative paths to explicit component identities.",
        ),
    ] = None,
    index_version: Annotated[
        str,
        typer.Option("--index-version", help="Version label stored in the index."),
    ] = "local",
    max_seconds: Annotated[
        int,
        typer.Option(
            "--max-seconds",
            min=1,
            help="Stop after this many seconds; no partial index is written (default 600).",
        ),
    ] = MAX_SCAN_SECONDS,
) -> None:
    """Hash versioned files or manifest entries into an index that scan can use."""
    source_root = source.resolve()
    if not source_root.is_dir():
        typer.echo(f"error: index source is not a readable directory: {source}", err=True)
        raise typer.Exit(EXIT_READ_ERROR)

    output = out.resolve()
    deadline = Deadline(max_seconds)

    def report_progress(update: IndexProgress) -> None:
        typer.echo(
            f"progress: {update.seen} seen, {update.hashed} hashed, {update.skipped} skipped",
            err=True,
        )

    try:
        with read_only_guard(allowed_writes=[output], protected_roots=[source_root]):
            built = build_index(
                source_root,
                manifest=manifest,
                index_version=index_version,
                deadline=deadline,
                progress=report_progress,
            )
            output.write_text(
                json.dumps(built.document, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
    except ReadOnlyViolation as exc:
        typer.echo(
            f"error: refusing an unsafe write: {exc}. The index output must be outside the "
            f"source tree.",
            err=True,
        )
        raise typer.Exit(EXIT_UNSAFE_PATH) from exc
    except IndexBuildTimeoutError as exc:
        typer.echo(f"error: {exc}; no new index was written", err=True)
        raise typer.Exit(EXIT_INCOMPLETE) from exc
    except IndexBuildError as exc:
        typer.echo(f"error: {exc}", err=True)
        raise typer.Exit(EXIT_USAGE) from exc
    except ValueError as exc:
        typer.echo(f"error: invalid index version or data: {exc}", err=True)
        raise typer.Exit(EXIT_USAGE) from exc
    except OSError as exc:
        typer.echo(f"error: could not build the index: {exc}", err=True)
        raise typer.Exit(EXIT_READ_ERROR) from exc

    for warning in built.warnings:
        typer.echo(f"warning: {redact(warning)}", err=True)
    typer.echo(
        f"wrote {len(built.document['entries'])} entries to {output} "
        f"({built.hashed} hashed, {built.skipped} skipped)",
        err=True,
    )


if __name__ == "__main__":  # pragma: no cover - exercised through the console script tests
    app()
