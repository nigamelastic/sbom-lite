"""Runtime enforcement of the read-only guarantee.

``ReadOnlyGuard`` patches write-capable functions for the duration of a scan and raises
``ReadOnlyViolation`` if anything tries to write to a protected path or start a process.

The guard is a safety net against bugs, not a sandbox. It blocks the ordinary Python write APIs
listed in ``_OPERATIONS``; it cannot stop a C extension that opens a file directly. For hard
isolation, run sbom-lite as an unprivileged user with the target mounted read-only.

Thread safety: the patched functions are process-wide, so a guard must not be active in more than
one thread at a time. Nesting guards raises ``RuntimeError`` instead of corrupting the patch
stack.
"""

from __future__ import annotations

import builtins
import contextlib
import io
import os
import pathlib
import shutil
import subprocess  # nosec B404
import tempfile
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from typing import Any, Literal, Never

PathLike = str | os.PathLike[str]

#: Flags that make ``os.open`` write-capable. ``os.O_RDONLY`` is zero, so reads pass.
_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC

_ACTIVE = False


class ReadOnlyViolation(RuntimeError):  # noqa: N818 - public API name, documented in SPEC.md
    """Raised when guarded code attempts to modify the filesystem or start a process."""


@dataclass(frozen=True, slots=True)
class Violation:
    """One blocked operation, recorded before the exception is raised."""

    operation: str
    target: str


def _canonical(path: PathLike) -> str:
    """Return an absolute, symlink-resolved form of *path* for comparison."""
    return os.path.realpath(os.path.abspath(os.fspath(path)))


def _text(target: object) -> str | None:
    """Best-effort conversion of a path-like argument to text, for messages and allowlists."""
    if isinstance(target, str):
        return target
    if isinstance(target, bytes):
        return os.fsdecode(target)
    if isinstance(target, os.PathLike):
        return os.fsdecode(os.fspath(target))
    return None


def _mode_writes(mode: object) -> bool:
    """Whether an ``open`` mode string implies a write."""
    return isinstance(mode, str) and bool(set(mode) & set("wax+"))


def _within(resolved: str, roots: Iterable[str]) -> bool:
    return any(resolved == root or resolved.startswith(root + os.sep) for root in roots)


def _with_dir_fd(path: str, dir_fd: object) -> str:
    """Resolve *path* against *dir_fd* when the caller passed a directory descriptor.

    ``shutil.rmtree`` deletes through file descriptors (``os.unlink(name, dir_fd=fd)``), so a
    literal relative name would never match the allowlist. On Linux the descriptor can be resolved
    through ``/proc/self/fd``; when that is unavailable the literal path is kept, which fails
    closed because it is unlikely to match an allowlisted absolute root.
    """
    if dir_fd is None or not isinstance(dir_fd, int) or os.path.isabs(path):
        return path
    try:
        base = os.readlink(f"/proc/self/fd/{dir_fd}")
    except OSError:
        return path
    return os.path.join(base, path)


class ReadOnlyGuard:
    """Context manager that blocks filesystem writes and process execution.

    Parameters
    ----------
    allowed_writes:
        Paths that may be written. The SBOM output file belongs here. A path allows its own
        subtree, so an explicit output directory works as expected.
    protected_roots:
        Paths that may never be written, even if they also appear in ``allowed_writes``. The scan
        root belongs here.
    block_processes:
        Patch ``subprocess.Popen`` and ``os.system`` so no collector can shell out. Leave this on
        unless a test explicitly needs a subprocess.

    Notes
    -----
    Call ``allows()`` and ``assert_clean()`` from tests. A violation always raises; the
    ``violations`` list exists so a test that catches the exception can still assert on the
    attempt.
    """

    def __init__(
        self,
        *,
        allowed_writes: Iterable[PathLike] = (),
        protected_roots: Iterable[PathLike] = (),
        block_processes: bool = True,
    ) -> None:
        self._allowed = tuple(_canonical(path) for path in allowed_writes)
        self._protected = tuple(_canonical(path) for path in protected_roots)
        self._block_processes = block_processes
        self.violations: list[Violation] = []
        self._originals: list[tuple[object, str, Any]] = []
        self._installed = False

    # -- policy ---------------------------------------------------------

    def allows(self, target: object, *, dir_fd: object = None) -> bool:
        """Return whether writing to *target* is permitted.

        ``dir_fd`` resolves a relative name against a directory descriptor, matching the
        ``dir_fd`` arguments of ``os`` write functions.
        """
        text = _text(target)
        if text is None:
            return False
        resolved = _canonical(_with_dir_fd(text, dir_fd))
        if self._protected and _within(resolved, self._protected):
            return False
        return bool(self._allowed) and _within(resolved, self._allowed)

    def _block(self, operation: str, target: object | None) -> Never:
        shown = _text(target) or "<unknown>"
        self.violations.append(Violation(operation=operation, target=shown))
        raise ReadOnlyViolation(
            f"read-only guarantee violated: {operation}({shown!r}) is not allowed"
        )

    def assert_clean(self) -> None:
        """Fail if any operation was blocked, even if the caller caught the exception."""
        if self.violations:
            attempts = ", ".join(f"{v.operation}({v.target})" for v in self.violations)
            raise AssertionError(
                f"read-only guard blocked {len(self.violations)} attempt(s): {attempts}"
            )

    # -- patching -------------------------------------------------------

    def _replacement(
        self,
        operation: str,
        kind: str,
        original: Callable[..., Any],
        dir_position: int = -1,
    ) -> Callable[..., Any]:
        if kind == "process":

            def blocked(*args: Any, **kwargs: Any) -> Any:
                self._block(operation, None)

            return blocked

        if kind == "open":

            def guarded_open(file: object, *args: Any, **kwargs: Any) -> Any:
                mode = args[0] if args else kwargs.get("mode", "r")
                if _mode_writes(mode) and not self.allows(file):
                    self._block(operation, file)
                return original(file, *args, **kwargs)

            return guarded_open

        if kind == "os_open":

            def guarded_os_open(path: object, flags: int, *args: Any, **kwargs: Any) -> Any:
                if flags & _WRITE_FLAGS and not self.allows(path, dir_fd=kwargs.get("dir_fd")):
                    self._block(operation, path)
                return original(path, flags, *args, **kwargs)

            return guarded_os_open

        if kind == "pair":

            def guarded_pair(source: object, destination: object, *args: Any, **kwargs: Any) -> Any:
                if not self.allows(source, dir_fd=kwargs.get("src_dir_fd")):
                    self._block(operation, source)
                destination_dir_fd = kwargs.get("dst_dir_fd", kwargs.get("dir_fd"))
                if not self.allows(destination, dir_fd=destination_dir_fd):
                    self._block(operation, destination)
                return original(source, destination, *args, **kwargs)

            return guarded_pair

        if kind == "destination":

            def guarded_destination(
                source: object, destination: object, *args: Any, **kwargs: Any
            ) -> Any:
                if not self.allows(destination):
                    self._block(operation, destination)
                return original(source, destination, *args, **kwargs)

            return guarded_destination

        if kind == "tempfile":

            def guarded_tempfile(*args: Any, **kwargs: Any) -> Any:
                target = kwargs.get("dir")
                if target is None and len(args) > dir_position:
                    target = args[dir_position]
                if target is None:
                    target = tempfile.gettempdir()
                if not self.allows(target):
                    self._block(operation, target)
                return original(*args, **kwargs)

            return guarded_tempfile

        def guarded_path(target: object, *args: Any, **kwargs: Any) -> Any:
            if not self.allows(target, dir_fd=kwargs.get("dir_fd")):
                self._block(operation, target)
            return original(target, *args, **kwargs)

        return guarded_path

    def _install(self) -> None:
        global _ACTIVE
        if _ACTIVE:
            raise RuntimeError("a ReadOnlyGuard is already active; guards cannot be nested")
        _ACTIVE = True
        try:
            for operation in _OPERATIONS:
                if operation.kind == "process" and not self._block_processes:
                    continue
                original = getattr(operation.obj, operation.attr)
                replacement = self._replacement(
                    operation.name, operation.kind, original, operation.dir_position
                )
                self._originals.append((operation.obj, operation.attr, original))
                setattr(operation.obj, operation.attr, replacement)
            self._installed = True
        except BaseException:
            self._restore()
            _ACTIVE = False
            raise

    def _restore(self) -> None:
        global _ACTIVE
        while self._originals:
            obj, attr, original = self._originals.pop()
            setattr(obj, attr, original)
        self._installed = False
        _ACTIVE = False

    def __enter__(self) -> ReadOnlyGuard:
        self._install()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self._restore()


@dataclass(frozen=True, slots=True)
class _Operation:
    obj: object
    attr: str
    name: str
    kind: Literal["path", "open", "os_open", "pair", "destination", "tempfile", "process"]
    dir_position: int = -1


_OPERATIONS: tuple[_Operation, ...] = (
    # pathlib.Path write methods
    _Operation(pathlib.Path, "open", "pathlib.Path.open", "open"),
    _Operation(pathlib.Path, "write_text", "pathlib.Path.write_text", "path"),
    _Operation(pathlib.Path, "write_bytes", "pathlib.Path.write_bytes", "path"),
    _Operation(pathlib.Path, "touch", "pathlib.Path.touch", "path"),
    _Operation(pathlib.Path, "mkdir", "pathlib.Path.mkdir", "path"),
    _Operation(pathlib.Path, "unlink", "pathlib.Path.unlink", "path"),
    _Operation(pathlib.Path, "rmdir", "pathlib.Path.rmdir", "path"),
    _Operation(pathlib.Path, "rename", "pathlib.Path.rename", "pair"),
    _Operation(pathlib.Path, "replace", "pathlib.Path.replace", "pair"),
    _Operation(pathlib.Path, "chmod", "pathlib.Path.chmod", "path"),
    _Operation(pathlib.Path, "symlink_to", "pathlib.Path.symlink_to", "path"),
    _Operation(pathlib.Path, "hardlink_to", "pathlib.Path.hardlink_to", "path"),
    # builtins and io
    _Operation(builtins, "open", "builtins.open", "open"),
    _Operation(io, "open", "io.open", "open"),
    # os
    _Operation(os, "open", "os.open", "os_open"),
    _Operation(os, "mkdir", "os.mkdir", "path"),
    _Operation(os, "makedirs", "os.makedirs", "path"),
    _Operation(os, "remove", "os.remove", "path"),
    _Operation(os, "unlink", "os.unlink", "path"),
    _Operation(os, "rmdir", "os.rmdir", "path"),
    _Operation(os, "removedirs", "os.removedirs", "path"),
    _Operation(os, "rename", "os.rename", "pair"),
    _Operation(os, "replace", "os.replace", "pair"),
    _Operation(os, "chmod", "os.chmod", "path"),
    _Operation(os, "chown", "os.chown", "path"),
    _Operation(os, "lchown", "os.lchown", "path"),
    _Operation(os, "truncate", "os.truncate", "path"),
    _Operation(os, "utime", "os.utime", "path"),
    _Operation(os, "symlink", "os.symlink", "pair"),
    _Operation(os, "link", "os.link", "pair"),
    _Operation(os, "mknod", "os.mknod", "path"),
    _Operation(os, "mkfifo", "os.mkfifo", "path"),
    # shutil: copying writes only the destination; moving removes the source too
    _Operation(shutil, "copy", "shutil.copy", "destination"),
    _Operation(shutil, "copy2", "shutil.copy2", "destination"),
    _Operation(shutil, "copyfile", "shutil.copyfile", "destination"),
    _Operation(shutil, "copytree", "shutil.copytree", "destination"),
    _Operation(shutil, "copymode", "shutil.copymode", "destination"),
    _Operation(shutil, "copystat", "shutil.copystat", "destination"),
    _Operation(shutil, "move", "shutil.move", "pair"),
    _Operation(shutil, "rmtree", "shutil.rmtree", "path"),
    # tempfile: creation is a write, so the directory must be allowlisted
    _Operation(tempfile, "mkstemp", "tempfile.mkstemp", "tempfile", 2),
    _Operation(tempfile, "mkdtemp", "tempfile.mkdtemp", "tempfile", 2),
    _Operation(tempfile, "TemporaryFile", "tempfile.TemporaryFile", "tempfile", 2),
    _Operation(tempfile, "TemporaryDirectory", "tempfile.TemporaryDirectory", "tempfile", 2),
    _Operation(tempfile, "NamedTemporaryFile", "tempfile.NamedTemporaryFile", "tempfile", 6),
    # process execution
    _Operation(subprocess, "Popen", "subprocess.Popen", "process"),
    _Operation(os, "system", "os.system", "process"),
)


@contextlib.contextmanager
def read_only_guard(
    *,
    allowed_writes: Iterable[PathLike] = (),
    protected_roots: Iterable[PathLike] = (),
    block_processes: bool = True,
) -> Iterator[ReadOnlyGuard]:
    """Context manager form of :class:`ReadOnlyGuard`."""
    with ReadOnlyGuard(
        allowed_writes=allowed_writes,
        protected_roots=protected_roots,
        block_processes=block_processes,
    ) as guard:
        yield guard
