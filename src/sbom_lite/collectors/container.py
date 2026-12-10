"""Read pre-unpacked container image layers, with OCI-style precedence.

The tool never pulls an image and never calls Docker, Podman, ``crane``, or ``skopeo``. The user
unpacks the layers in order (base first) and passes the directories in that order.

Precedence rules, matching ordinary image semantics:

* A path in a later layer replaces the same path in an earlier layer.
* A ``.wh.<name>`` file in a layer removes ``<name>`` from lower layers.
* A ``.wh..wh..opq`` file makes its directory opaque: lower-layer contents of that directory are
  hidden.
* A component survives only if at least one of its evidence paths is visible in the merged view.
  This is what drops a stale package database from a lower layer.
"""

from __future__ import annotations

import posixpath
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from sbom_lite.collectors.base import CollectorResult, dedupe_components
from sbom_lite.collectors.languages import collect_languages
from sbom_lite.collectors.linux import collect_linux
from sbom_lite.collectors.native import collect_native
from sbom_lite.models import Component, Evidence
from sbom_lite.safefs import MAX_FILES_PER_SCAN, Deadline, SkippedFile, relative_posix, walk_files

_WHITEOUT_PREFIX = ".wh."
_OPAQUE = ".wh..wh..opq"


@dataclass(frozen=True, slots=True)
class _Layer:
    index: int
    root: Path
    files: list[Path]
    whiteouts: tuple[str, ...]
    skipped: tuple[SkippedFile, ...]
    timed_out: bool
    hit_file_limit: bool


def _is_whiteout(relative_path: str) -> bool:
    return posixpath.basename(relative_path).startswith(_WHITEOUT_PREFIX)


def _load_layer(index: int, root: Path, max_files: int, deadline: Deadline | None) -> _Layer:
    walk = walk_files(root, max_files=max_files, deadline=deadline)
    files: list[Path] = []
    whiteouts: list[str] = []
    for path in walk.files:
        relative = relative_posix(root, path)
        if _is_whiteout(relative):
            whiteouts.append(relative)
        else:
            files.append(path)
    return _Layer(
        index=index,
        root=root,
        files=files,
        whiteouts=tuple(sorted(whiteouts)),
        skipped=tuple(walk.skipped),
        timed_out=walk.timed_out,
        hit_file_limit=walk.hit_file_limit,
    )


def _remove_lower(
    visible: dict[str, int],
    *,
    prefix: str,
    layer_index: int,
) -> None:
    """Remove entries under *prefix* that came from a lower layer."""
    for key in list(visible):
        if visible[key] >= layer_index:
            continue
        if not prefix or key == prefix or key.startswith(prefix + "/"):
            del visible[key]


def _apply_whiteouts(visible: dict[str, int], layer: _Layer) -> None:
    for whiteout in layer.whiteouts:
        directory, name = posixpath.split(whiteout)
        if name == _OPAQUE:
            _remove_lower(visible, prefix=directory, layer_index=layer.index)
            continue
        target = posixpath.join(directory, name[len(_WHITEOUT_PREFIX) :])
        _remove_lower(visible, prefix=target, layer_index=layer.index)


def _visibility(layers: Sequence[_Layer]) -> dict[str, int]:
    visible: dict[str, int] = {}
    for layer in layers:
        for path in layer.files:
            visible[relative_posix(layer.root, path)] = layer.index
        _apply_whiteouts(visible, layer)
    return visible


def _is_visible_from_layer(path: str, visible: dict[str, int], layer_index: int) -> bool:
    """Whether *path* (or anything under it) is supplied by the given layer."""
    if visible.get(path) == layer_index:
        return True
    prefix = path.rstrip("/") + "/"
    return any(owner == layer_index and key.startswith(prefix) for key, owner in visible.items())


def _filter_component(
    component: Component,
    visible: dict[str, int],
    layer_index: int,
) -> Component | None:
    kept: list[Evidence] = []
    has_location = False
    for evidence in component.evidence:
        if evidence.type == "hash" or not evidence.path:
            kept.append(evidence)
        elif _is_visible_from_layer(evidence.path, visible, layer_index):
            kept.append(evidence)
            has_location = True
    if not has_location:
        return None
    return component.model_copy(update={"evidence": kept})


def collect_container(
    layers: Sequence[Path],
    *,
    max_files: int = MAX_FILES_PER_SCAN,
    deadline: Deadline | None = None,
) -> CollectorResult:
    """Collect components from pre-unpacked layers, later layers taking precedence.

    Parameters
    ----------
    layers:
        Layer directories in image order: base layer first, newest layer last.
    max_files:
        Per-layer file cap, passed through to the safe walk.
    deadline:
        Optional wall-clock budget. If it expires while layers are being read, no components
        are reported because layer precedence would be incomplete.
    """
    result = CollectorResult(source="container")
    if not layers:
        result.warnings.append("no container layers were supplied")
        return result

    loaded: list[_Layer] = []
    for index, layer_path in enumerate(layers):
        if deadline is not None and deadline.expired():
            result.mark_incomplete(deadline.reason)
            return result
        root = layer_path.resolve(strict=False)
        if not root.is_dir():
            result.warnings.append(f"container layer is not a readable directory: {layer_path}")
            continue
        layer = _load_layer(index, root, max_files, deadline)
        if layer.timed_out:
            if deadline is not None:
                result.mark_incomplete(deadline.reason)
            result.warnings.append(
                "container layer scan stopped early; no components are reported because "
                "layer precedence would be incomplete"
            )
            return result
        if layer.hit_file_limit:
            result.mark_incomplete(f"scan file limit of {max_files} reached in a container layer")
            result.warnings.append(
                "container layer exceeded the file limit; no components are reported because "
                "layer precedence would be incomplete"
            )
            return result
        loaded.append(layer)

    if not loaded:
        result.warnings.append("none of the supplied container layers could be read")
        return result

    for loaded_layer in loaded:
        result.skipped.extend(loaded_layer.skipped)

    visible = _visibility(loaded)

    # Collect top-down so a later layer wins any deterministic tie.
    for loaded_layer in reversed(loaded):
        for collector in (collect_linux, collect_native, collect_languages):
            if deadline is not None and deadline.expired():
                result.mark_incomplete(deadline.reason)
                result.components = dedupe_components(result.components)
                result.skipped.sort(key=lambda skipped: skipped.path)
                return result
            collected = collector(loaded_layer.root, deadline=deadline)
            result.skipped.extend(collected.skipped)
            result.truncated.extend(collected.truncated)
            result.warnings.extend(collected.warnings)
            result.incomplete = result.incomplete or collected.incomplete
            for component in collected.components:
                filtered = _filter_component(component, visible, loaded_layer.index)
                if filtered is not None:
                    result.components.append(filtered)

    result.components = dedupe_components(result.components)
    result.skipped.sort(key=lambda skipped: skipped.path)
    return result
