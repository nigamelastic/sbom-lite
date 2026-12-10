"""Bounded, read-only filesystem helpers.

Every collector reads through this module so that the resource limits in ``SPEC.md`` §7 are
applied in one place: 8 MiB per file, a file-count cap, containment checks against the scan
root, and an explicit record of anything skipped.
"""

from __future__ import annotations

import os
import stat
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

#: Maximum number of bytes read from any single file.
MAX_FILE_BYTES = 8 * 1024 * 1024

#: Maximum number of files visited in one scan.
MAX_FILES_PER_SCAN = 100_000

#: Default wall-clock budget for a scan, in seconds.
MAX_SCAN_SECONDS = 600


class Deadline:
    """A monotonic wall-clock budget for one scan.

    The clock is injectable so tests can expire a budget without sleeping. Production code uses
    :func:`time.monotonic`, which cannot jump backwards when the system clock changes.
    """

    __slots__ = ("_clock", "seconds", "started")

    def __init__(
        self,
        seconds: float,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if seconds <= 0:
            raise ValueError("scan time budget must be greater than zero")
        self.seconds = float(seconds)
        self._clock = clock
        self.started = clock()

    def elapsed(self) -> float:
        """Seconds spent since the budget started."""
        return max(0.0, self._clock() - self.started)

    def remaining(self) -> float:
        """Seconds left before the budget expires, never negative."""
        return max(0.0, self.seconds - self.elapsed())

    def expired(self) -> bool:
        """Whether the budget has been consumed."""
        return self.elapsed() >= self.seconds

    @property
    def reason(self) -> str:
        """Plain-language explanation for an incomplete-scan report."""
        return f"scan time budget of {self.seconds:g}s expired"


@dataclass(frozen=True, slots=True)
class SkippedFile:
    """A path that was deliberately not read, and why."""

    path: str
    reason: str


@dataclass(frozen=True, slots=True)
class ReadResult:
    """Result of a bounded read."""

    path: Path
    text: str
    size: int
    truncated: bool


@dataclass(slots=True)
class WalkResult:
    """Files found under a root, plus everything skipped on the way."""

    files: list[Path] = field(default_factory=list)
    skipped: list[SkippedFile] = field(default_factory=list)
    timed_out: bool = False
    hit_file_limit: bool = False


def is_within(root: Path, candidate: Path) -> bool:
    """Return whether *candidate* resolves to *root* or a path inside it."""
    try:
        root_resolved = root.resolve(strict=False)
        candidate_resolved = candidate.resolve(strict=False)
    except (OSError, RuntimeError):
        # RuntimeError covers symlink loops on some platforms.
        return False
    return candidate_resolved == root_resolved or root_resolved in candidate_resolved.parents


def safe_path(root: Path, *parts: str) -> Path | None:
    """Join *parts* onto *root*, returning ``None`` if the result escapes the root."""
    candidate = root.joinpath(*parts)
    return candidate if is_within(root, candidate) else None


def relative_posix(root: Path, path: Path) -> str:
    """Path relative to the scan root, with forward slashes, for stable evidence pointers."""
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def read_text_bounded(
    path: Path,
    *,
    max_bytes: int = MAX_FILE_BYTES,
    encoding: str = "utf-8",
    errors: str = "replace",
) -> ReadResult:
    """Read at most *max_bytes* from *path* in binary mode.

    The file is opened read-only. Decoding errors are replaced rather than raised so one bad byte
    cannot abort a scan; callers that care about encoding can inspect the text.
    """
    with path.open("rb") as handle:
        data = handle.read(max_bytes + 1)
    truncated = len(data) > max_bytes
    if truncated:
        data = data[:max_bytes]
    return ReadResult(
        path=path,
        text=data.decode(encoding, errors=errors),
        size=len(data),
        truncated=truncated,
    )


def walk_files(
    root: Path,
    *,
    max_files: int = MAX_FILES_PER_SCAN,
    deadline: Deadline | None = None,
) -> WalkResult:
    """Walk *root* deterministically, skipping non-regular files and escaping symlinks.

    Directories are not followed through symlinks. The walk stops at *max_files* and records the
    limit in ``skipped`` so callers can report an incomplete scan honestly. When *deadline*
    expires, the walk stops, sets ``timed_out``, and records the path where it stopped.
    """
    result = WalkResult()
    root_resolved = root.resolve(strict=False)

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for filename in sorted(filenames):
            path = Path(dirpath, filename)
            shown = relative_posix(root_resolved, path)
            if deadline is not None and deadline.expired():
                result.timed_out = True
                result.skipped.append(
                    SkippedFile(shown, f"scan time budget of {deadline.seconds:g}s expired")
                )
                return result
            try:
                info = path.lstat()
            except OSError as exc:
                result.skipped.append(SkippedFile(shown, f"stat failed: {exc.strerror or exc}"))
                continue

            if stat.S_ISLNK(info.st_mode):
                if not is_within(root_resolved, path):
                    result.skipped.append(SkippedFile(shown, "symlink escapes scan root"))
                    continue
                try:
                    info = path.stat()
                except OSError as exc:
                    result.skipped.append(
                        SkippedFile(shown, f"broken symlink: {exc.strerror or exc}")
                    )
                    continue

            if not stat.S_ISREG(info.st_mode):
                result.skipped.append(SkippedFile(shown, "not a regular file"))
                continue

            if len(result.files) >= max_files:
                result.hit_file_limit = True
                result.skipped.append(SkippedFile(shown, f"scan file limit of {max_files} reached"))
                return result

            result.files.append(path)

    return result


def conditionally_relative(root: Path, path: Path) -> str:
    """Alias kept for readability at call sites that already resolved the root."""
    return relative_posix(root, path)
