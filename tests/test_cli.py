"""End-to-end CLI tests.

These exercise the full path: collect, export, write, and read back. The read-only guard runs
inside ``scan`` itself, so a regression in the guard shows up here as a failed exit code.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

from typer.testing import CliRunner

import sbom_lite.cli as cli_module
from sbom_lite.cli import app
from sbom_lite.collectors.base import CollectorResult
from sbom_lite.exporters.cyclonedx import render_cyclonedx
from sbom_lite.index_build import build_index
from sbom_lite.models import Component, Evidence, Method, ScanStatus
from schema_support import assert_valid_cyclonedx, assert_valid_spdx

runner = CliRunner()

FIXTURES = Path(__file__).resolve().parent / "fixtures"
TARGET = FIXTURES / "linux" / "combined"
LAYER1 = FIXTURES / "container" / "layer1"
LAYER2 = FIXTURES / "container" / "layer2"


def inferred_component() -> Component:
    return Component(
        name="synthetic-inferred",
        version="2.0",
        confidence=0.3,
        method=Method.INFERRED,
        evidence=[Evidence(type="file", path="opt/bin/app", offset=128)],
        notes="guessed from a version string in a binary",
    )


def test_scan_writes_cyclonedx(tmp_path: Path) -> None:
    output = tmp_path / "bom.json"

    result = runner.invoke(app, ["scan", str(TARGET), "--out", str(output)])

    assert result.exit_code == 0, result.output
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["specVersion"] == "1.5"
    assert len(payload["components"]) == 8


def test_scan_prints_to_stdout_without_out() -> None:
    result = runner.invoke(app, ["scan", str(TARGET), "--no-timestamps"])

    assert result.exit_code == 0, result.output
    assert '"bomFormat": "CycloneDX"' in result.output


def test_scan_supports_spdx(tmp_path: Path) -> None:
    output = tmp_path / "sbom.spdx.json"

    result = runner.invoke(
        app,
        ["scan", str(TARGET), "--format", "spdx", "--out", str(output), "--no-timestamps"],
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["spdxVersion"] == "SPDX-2.3"
    assert payload["creationInfo"]["created"] == "1970-01-01T00:00:00Z"


def test_scan_timestamps_are_opt_out(tmp_path: Path) -> None:
    output = tmp_path / "bom.json"

    result = runner.invoke(app, ["scan", str(TARGET), "--out", str(output)])

    assert result.exit_code == 0, result.output
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert "timestamp" in payload["metadata"]


def test_scan_rejects_unknown_format(tmp_path: Path) -> None:
    result = runner.invoke(app, ["scan", str(TARGET), "--format", "xml"])

    assert result.exit_code == 2
    assert "unsupported format" in result.output


def test_scan_rejects_network_flag() -> None:
    result = runner.invoke(app, ["scan", str(TARGET), "--allow-network"])

    assert result.exit_code == 2
    assert "network enrichment is not implemented" in result.output


def test_scan_missing_target_is_a_read_error() -> None:
    result = runner.invoke(app, ["scan", "/nonexistent/sbom-lite-target"])

    assert result.exit_code == 1
    assert "not a readable directory" in result.output


def test_scan_refuses_output_inside_target(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "app.txt").write_text("synthetic", encoding="utf-8")
    output = target / "sbom.json"

    result = runner.invoke(app, ["scan", str(target), "--out", str(output)])

    assert result.exit_code == 3
    assert "refusing an unsafe write" in result.output
    assert not output.exists()


def test_scan_with_diff_reports_changes(tmp_path: Path) -> None:
    previous = tmp_path / "previous.json"
    previous.write_text(
        render_cyclonedx(
            [
                Component(
                    name="synthetic-core",
                    version="0.0.1",
                    package_type="deb",
                    confidence=0.9,
                    method=Method.PACKAGE_DB,
                    evidence=[Evidence(type="file", path="var/lib/dpkg/status", line=1)],
                )
            ]
        ),
        encoding="utf-8",
    )
    output = tmp_path / "bom.json"

    result = runner.invoke(
        app, ["scan", str(TARGET), "--out", str(output), "--diff", str(previous)]
    )

    assert result.exit_code == 0, result.output
    assert "diff:" in result.output


def test_scan_with_diff_requires_out() -> None:
    result = runner.invoke(app, ["scan", str(TARGET), "--diff", "previous.json"])

    assert result.exit_code == 2
    assert "--diff needs a new SBOM" in result.output


def test_review_explains_low_confidence_items(tmp_path: Path) -> None:
    path = tmp_path / "bom.json"
    path.write_text(render_cyclonedx([inferred_component()]), encoding="utf-8")

    result = runner.invoke(app, ["review", str(path)])

    assert result.exit_code == 0, result.output
    assert "need a human" in result.output
    assert "guessed from a version string" in result.output
    assert "How to verify" in result.output


def test_review_says_nothing_when_everything_is_confirmed(tmp_path: Path) -> None:
    path = tmp_path / "bom.json"
    confirmed = Component(
        name="synthetic-core",
        version="1.0.0",
        package_type="deb",
        confidence=0.9,
        method=Method.PACKAGE_DB,
        evidence=[Evidence(type="file", path="var/lib/dpkg/status", line=1)],
    )
    path.write_text(render_cyclonedx([confirmed]), encoding="utf-8")

    result = runner.invoke(app, ["review", str(path)])

    assert result.exit_code == 0, result.output
    assert "Nothing needs review" in result.output


def test_review_rejects_unrecognised_file(tmp_path: Path) -> None:
    path = tmp_path / "unknown.json"
    path.write_text("{}", encoding="utf-8")

    result = runner.invoke(app, ["review", str(path)])

    assert result.exit_code == 2
    assert "unrecognised SBOM format" in result.output


def test_diff_command(tmp_path: Path) -> None:
    before = tmp_path / "before.json"
    after = tmp_path / "after.json"
    base = Component(
        name="synthetic-core",
        version="1.0.0",
        package_type="deb",
        confidence=0.9,
        method=Method.PACKAGE_DB,
        evidence=[Evidence(type="file", path="var/lib/dpkg/status", line=1)],
    )
    before.write_text(render_cyclonedx([base]), encoding="utf-8")
    after.write_text(
        render_cyclonedx([base.model_copy(update={"version": "1.1.0"})]), encoding="utf-8"
    )

    result = runner.invoke(app, ["diff", str(before), str(after)])

    assert result.exit_code == 0, result.output
    assert "1 changed" in result.output
    assert "1.0.0 -> 1.1.0" in result.output


def test_version_flag() -> None:
    result = runner.invoke(app, ["--version"])

    assert result.exit_code == 0
    assert "sbom-lite" in result.output


def test_layers_merges_in_image_order(tmp_path: Path) -> None:
    output = tmp_path / "layers.json"

    result = runner.invoke(
        app,
        ["layers", str(LAYER1), str(LAYER2), "--out", str(output), "--no-timestamps"],
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(output.read_text(encoding="utf-8"))
    components = {component["name"]: component for component in payload["components"]}
    assert components["synthetic-container-a"]["version"] == "2.0.0"
    assert components["synthetic-container-b"]["version"] == "3.0.0"
    assert "synthetic-container-stale" not in components
    assert "example.invalid/current-dependency" in components


def test_layers_supports_spdx(tmp_path: Path) -> None:
    output = tmp_path / "layers.spdx.json"

    result = runner.invoke(
        app,
        ["layers", str(LAYER1), str(LAYER2), "--format", "spdx", "--out", str(output)],
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(output.read_text(encoding="utf-8"))
    assert payload["spdxVersion"] == "SPDX-2.3"
    assert len(payload["packages"]) == 3


def test_layers_refuses_output_inside_a_layer(tmp_path: Path) -> None:
    first = tmp_path / "layer1"
    second = tmp_path / "layer2"
    shutil.copytree(LAYER1, first)
    shutil.copytree(LAYER2, second)
    output = first / "bom.json"

    result = runner.invoke(
        app,
        ["layers", str(first), str(second), "--out", str(output)],
    )

    assert result.exit_code == 3
    assert "refusing an unsafe write" in result.output
    assert not output.exists()


def test_layers_missing_directory_is_a_read_error() -> None:
    result = runner.invoke(app, ["layers", str(LAYER1), "/nonexistent/layer"])

    assert result.exit_code == 1
    assert "not readable" in result.output


def test_layers_requires_at_least_one_argument() -> None:
    result = runner.invoke(app, ["layers"])

    assert result.exit_code == 2


def test_scan_uses_a_custom_index(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "artifact.bin").write_bytes(b"synthetic custom index payload")
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "files": [
                    {
                        "path": "artifact.bin",
                        "name": "custom-lib",
                        "version": "1.2.3",
                        "license": "MIT",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    built = build_index(target, manifest=manifest)
    index = tmp_path / "index.json"
    index.write_text(json.dumps(built.document), encoding="utf-8")
    output = tmp_path / "bom.json"

    result = runner.invoke(
        app,
        [
            "scan",
            str(target),
            "--index",
            str(index),
            "--out",
            str(output),
            "--no-timestamps",
        ],
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(output.read_text(encoding="utf-8"))
    component = next(item for item in payload["components"] if item["name"] == "custom-lib")
    properties = {item["name"]: item["value"] for item in component["properties"]}
    assert properties["sbom-lite:method"] == "hash_index"
    assert properties["sbom-lite:confidence"] == "0.95"
    assert properties["sbom-lite:needs_review"] == "false"


def test_scan_rejects_an_invalid_custom_index(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "artifact.bin").write_text("payload", encoding="utf-8")
    index = tmp_path / "index.json"
    index.write_text("{not json", encoding="utf-8")

    result = runner.invoke(
        app,
        ["scan", str(target), "--index", str(index), "--out", str(tmp_path / "bom.json")],
    )

    assert result.exit_code == 2
    assert "invalid index" in result.output


def test_scan_passes_the_default_time_budget_to_collectors(
    monkeypatch,
) -> None:
    seen: dict[str, float] = {}

    def fake_collect(root, index=None, *, deadline=None):
        assert deadline is not None
        seen["seconds"] = deadline.seconds
        return CollectorResult(source="scan")

    monkeypatch.setattr(cli_module, "_collect", fake_collect)

    result = runner.invoke(app, ["scan", str(TARGET), "--no-timestamps"])

    assert result.exit_code == 0, result.output
    assert seen["seconds"] == 600


def test_scan_honours_a_custom_time_budget(monkeypatch) -> None:
    seen: dict[str, float] = {}

    def fake_collect(root, index=None, *, deadline=None):
        assert deadline is not None
        seen["seconds"] = deadline.seconds
        return CollectorResult(source="scan")

    monkeypatch.setattr(cli_module, "_collect", fake_collect)

    result = runner.invoke(app, ["scan", str(TARGET), "--max-seconds", "42", "--no-timestamps"])

    assert result.exit_code == 0, result.output
    assert seen["seconds"] == 42


def test_scan_rejects_a_non_positive_time_budget() -> None:
    result = runner.invoke(app, ["scan", str(TARGET), "--max-seconds", "0"])

    assert result.exit_code == 2


def test_scan_reports_an_incomplete_scan(tmp_path: Path, monkeypatch) -> None:
    output = tmp_path / "bom.json"

    def fake_collect(root, index=None, *, deadline=None):
        assert deadline is not None
        result = CollectorResult(source="scan")
        result.mark_incomplete("scan time budget of 60s expired")
        return result

    monkeypatch.setattr(cli_module, "_collect", fake_collect)

    result = runner.invoke(
        app,
        ["scan", str(TARGET), "--out", str(output), "--no-timestamps"],
    )

    assert result.exit_code == 4
    assert "results are incomplete" in result.output
    assert output.exists()
    payload = json.loads(output.read_text(encoding="utf-8"))
    properties = {entry["name"]: entry["value"] for entry in payload["metadata"]["properties"]}
    assert properties["sbom-lite:scan:complete"] == "false"
    assert properties["sbom-lite:scan:reason"] == "scan time budget of 60s expired"
    assert properties["sbom-lite:scan:max_seconds"] == "600"


def test_scan_records_a_complete_status(tmp_path: Path) -> None:
    output = tmp_path / "bom.json"

    result = runner.invoke(
        app,
        ["scan", str(TARGET), "--out", str(output), "--no-timestamps"],
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(output.read_text(encoding="utf-8"))
    properties = {entry["name"]: entry["value"] for entry in payload["metadata"]["properties"]}
    assert properties["sbom-lite:scan:complete"] == "true"
    assert properties["sbom-lite:scan:skipped"] == "0"
    assert properties["sbom-lite:scan:max_seconds"] == "600"


def test_scan_counts_a_skipped_path_once(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "regular.txt").write_text("synthetic\n", encoding="utf-8")
    (target / "dangling").symlink_to(target / "missing")
    output = tmp_path / "bom.json"

    result = runner.invoke(
        app,
        ["scan", str(target), "--out", str(output), "--no-timestamps"],
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(output.read_text(encoding="utf-8"))
    properties = {entry["name"]: entry["value"] for entry in payload["metadata"]["properties"]}
    assert properties["sbom-lite:scan:skipped"] == "1"
    assert "1 path(s) were skipped" in result.output


def test_scan_records_a_file_limit_as_incomplete(tmp_path: Path, monkeypatch) -> None:
    output = tmp_path / "bom.json"

    def fake_collect(root, index=None, *, deadline=None):
        result = CollectorResult(source="scan")
        result.mark_incomplete("scan file limit of 100000 reached")
        return result

    monkeypatch.setattr(cli_module, "_collect", fake_collect)

    result = runner.invoke(
        app,
        ["scan", str(TARGET), "--out", str(output), "--no-timestamps"],
    )

    assert result.exit_code == 4
    payload = json.loads(output.read_text(encoding="utf-8"))
    properties = {entry["name"]: entry["value"] for entry in payload["metadata"]["properties"]}
    assert properties["sbom-lite:scan:complete"] == "false"
    assert "file limit" in properties["sbom-lite:scan:reason"]


def test_layers_reports_an_incomplete_scan(tmp_path: Path, monkeypatch) -> None:
    output = tmp_path / "layers.json"

    def fake_container(layers, *, deadline=None, max_files=100_000):
        assert deadline is not None
        result = CollectorResult(source="container")
        result.mark_incomplete("scan time budget of 60s expired")
        return result

    monkeypatch.setattr(cli_module, "collect_container", fake_container)

    result = runner.invoke(
        app,
        ["layers", str(LAYER1), str(LAYER2), "--out", str(output), "--no-timestamps"],
    )

    assert result.exit_code == 4
    assert "results are incomplete" in result.output
    assert output.exists()
    payload = json.loads(output.read_text(encoding="utf-8"))
    properties = {entry["name"]: entry["value"] for entry in payload["metadata"]["properties"]}
    assert properties["sbom-lite:scan:complete"] == "false"
    assert properties["sbom-lite:scan:reason"] == "scan time budget of 60s expired"


def test_diff_warns_about_an_incomplete_input(tmp_path: Path) -> None:
    incomplete = tmp_path / "incomplete.json"
    complete = tmp_path / "complete.json"
    item = Component(
        name="synthetic-core",
        version="1.0.0",
        package_type="deb",
        confidence=0.9,
        method=Method.PACKAGE_DB,
        evidence=[Evidence(type="file", path="var/lib/dpkg/status", line=1)],
    )
    incomplete.write_text(
        render_cyclonedx(
            [item],
            status=ScanStatus(complete=False, reason="scan time budget of 1s expired"),
        ),
        encoding="utf-8",
    )
    complete.write_text(render_cyclonedx([item]), encoding="utf-8")

    result = runner.invoke(app, ["diff", str(incomplete), str(complete)])

    assert result.exit_code == 0, result.output
    assert "incomplete" in result.output
    assert "may be misleading" in result.output


def test_review_warns_about_an_incomplete_scan(tmp_path: Path) -> None:
    path = tmp_path / "bom.json"
    path.write_text(
        render_cyclonedx(
            [inferred_component()],
            status=ScanStatus(complete=False, reason="scan time budget of 1s expired"),
        ),
        encoding="utf-8",
    )

    result = runner.invoke(app, ["review", str(path)])

    assert result.exit_code == 0, result.output
    assert "SBOM is incomplete" in result.output
    assert "may miss components" in result.output


def test_scan_collects_homebrew(tmp_path: Path) -> None:
    output = tmp_path / "bom.json"

    result = runner.invoke(
        app,
        ["scan", str(FIXTURES / "native" / "homebrew"), "--out", str(output)],
    )

    assert result.exit_code == 0, result.output
    purls = {item["purl"] for item in json.loads(output.read_text(encoding="utf-8"))["components"]}
    assert "pkg:brew/synthetic-alpha@1.2.3" in purls
    assert "pkg:brew/synthetic-beta@2.0.0" in purls


def test_scan_collects_nix(tmp_path: Path) -> None:
    output = tmp_path / "bom.json"

    result = runner.invoke(
        app,
        ["scan", str(FIXTURES / "native" / "nix"), "--out", str(output)],
    )

    assert result.exit_code == 0, result.output
    purls = {item["purl"] for item in json.loads(output.read_text(encoding="utf-8"))["components"]}
    assert "pkg:generic/synthetic-gamma@3.1.4?distro=nix" in purls


def test_real_scan_output_matches_the_published_schemas(tmp_path: Path) -> None:
    for name, arguments, validate in (
        ("cyclonedx", ["--format", "cyclonedx"], assert_valid_cyclonedx),
        ("spdx", ["--format", "spdx"], assert_valid_spdx),
    ):
        output = tmp_path / f"{name}.json"
        result = runner.invoke(
            app,
            ["scan", str(TARGET), "--out", str(output), *arguments],
        )

        assert result.exit_code == 0, result.output
        validate(json.loads(output.read_text(encoding="utf-8")))


def test_inferred_scan_output_matches_the_published_schema(tmp_path: Path) -> None:
    output = tmp_path / "inferred.json"
    result = runner.invoke(
        app,
        [
            "scan",
            str(FIXTURES / "identifiers"),
            "--format",
            "spdx",
            "--out",
            str(output),
        ],
    )

    assert result.exit_code == 0, result.output
    assert_valid_spdx(json.loads(output.read_text(encoding="utf-8")))
