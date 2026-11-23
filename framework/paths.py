"""Central location for every user-writable path used by the framework.

All campaign data (scope, sessions, logs, findings, attack graphs, reports,
state, journals, artifacts) lives under a single data home::

    ~/.local/share/bugbountai/

Set ``BUGBOUNTAI_HOME`` to override it (handy for tests and isolated runs).
Source code and tracked example configs must never be used as a data store.

Security properties of the *writing* helpers in this module:

* directories are created/fixed to mode ``0700`` (:func:`ensure_dir`,
  :func:`ensure_parent`, :func:`write_sensitive_text`);
* sensitive files are created/fixed to mode ``0600`` (:func:`ensure_parent`,
  :func:`write_sensitive_text`);
* path components are validated — absolute parts, ``..`` and separators are
  rejected by :func:`get_data_path`, and every ensured path must stay under the
  data home (lexically, after normalization);
* symlinks are never followed while creating directories or files
  (``O_NOFOLLOW``), so a data directory swapped for a symlink is rejected;
* writes are atomic (temp file in the same directory + ``os.replace``), which
  makes concurrent writers safe and prevents partially written files after an
  interruption; stale temp files can be removed with
  :func:`cleanup_stale_temps`.

This module deliberately has no framework imports so it can be imported by
any layer without creating a dependency cycle.
"""

from __future__ import annotations

import contextlib
import os
import stat
import threading
import time
import uuid
from pathlib import Path

DATA_HOME_ENV = "BUGBOUNTAI_HOME"
DEFAULT_DATA_HOME = Path(".local") / "share" / "bugbountai"

DIR_MODE = 0o700
FILE_MODE = 0o600
TEMP_PREFIX = ".bugbountai-tmp-"

_O_RDONLY = os.O_RDONLY
_O_WRONLY = os.O_WRONLY
_O_CREAT = os.O_CREAT
_O_EXCL = os.O_EXCL
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


class PathSecurityError(ValueError):
    """Raised when a path escapes the data home or uses an unsafe symlink."""


# ── Location helpers ────────────────────────────────────────────────────────

def get_data_home() -> Path:
    """Return the data home directory (not created as a side effect).

    The ``BUGBOUNTAI_HOME`` override is expanded (``~``) and normalized to an
    absolute path so that all later containment checks are lexical and stable.
    """
    override = os.environ.get(DATA_HOME_ENV, "").strip()
    if override:
        return Path(os.path.abspath(os.path.expanduser(override)))
    return Path.home() / DEFAULT_DATA_HOME


def _validate_part(part: object) -> str:
    """Validate one relative path component supplied to :func:`get_data_path`."""
    text = os.fspath(part)  # type: ignore[arg-type]
    if isinstance(text, bytes):
        text = text.decode("utf-8")
    if not text or text in {".", ".."} or "\x00" in text:
        raise PathSecurityError(f"invalid path component: {text!r}")
    if "/" in text or "\\" in text or os.path.isabs(text):
        raise PathSecurityError(f"path component must be a single name: {text!r}")
    return text


def get_data_path(*parts: object) -> Path:
    """Return ``<data home>/<parts>`` without creating it.

    Each part must be a single relative name. ``..``, absolute paths and
    embedded separators are rejected — callers cannot escape the data home by
    composing paths through this helper.
    """
    return get_data_home().joinpath(*(_validate_part(p) for p in parts))


def _resolve_under_home(path: str | Path) -> tuple[Path, tuple[str, ...]]:
    """Normalize *path* and return ``(absolute path, parts below data home)``."""
    home = Path(os.path.abspath(os.path.expanduser(os.fspath(get_data_home()))))
    candidate = Path(os.path.normpath(os.path.abspath(os.fspath(path))))
    if candidate != home and home not in candidate.parents:
        raise PathSecurityError(f"path outside data home: {candidate}")
    return candidate, candidate.relative_to(home).parts


# ── Secure creation primitives ─────────────────────────────────────────────

@contextlib.contextmanager
def _managed_fd(fd: int):
    """Close a raw file descriptor on context exit."""
    try:
        yield fd
    finally:
        os.close(fd)


@contextlib.contextmanager
def _open_data_dir(relative_parts: tuple[str, ...]):
    """Open (creating if needed) a directory below the data home.

    Yields a directory fd that anchors all subsequent operations, so a parent
    directory cannot be swapped for a symlink between check and use. Every
    created/existing directory is fixed to ``DIR_MODE``.
    """
    home = get_data_home()
    try:
        if not (home.is_symlink() or home.exists()):
            os.makedirs(home, mode=DIR_MODE, exist_ok=True)
    except OSError as exc:
        raise PathSecurityError(f"cannot create data home: {home}") from exc

    flags = _O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW
    try:
        home_fd = os.open(home, flags)
    except OSError as exc:
        raise PathSecurityError(f"data home is not a real directory: {home}") from exc

    with contextlib.ExitStack() as stack:
        stack.enter_context(_managed_fd(home_fd))
        _fix_dir_mode(home_fd, home)
        fd = home_fd
        walked = home
        for part in relative_parts:
            walked = walked / part
            try:
                os.mkdir(part, DIR_MODE, dir_fd=fd)
            except FileExistsError:
                pass
            except OSError as exc:
                raise PathSecurityError(f"cannot create directory: {walked}") from exc
            try:
                child_fd = os.open(part, flags, dir_fd=fd)
            except OSError as exc:
                raise PathSecurityError(f"refusing symlink or invalid directory: {walked}") from exc
            stack.enter_context(_managed_fd(child_fd))
            _fix_dir_mode(child_fd, walked)
            fd = child_fd
        yield fd


def _fix_dir_mode(fd: int, display: Path) -> None:
    """Enforce ``DIR_MODE`` on an already opened directory."""
    try:
        if stat.S_IMODE(os.fstat(fd).st_mode) != DIR_MODE:
            os.fchmod(fd, DIR_MODE)
    except OSError as exc:
        raise PathSecurityError(f"cannot set mode 0700 on directory: {display}") from exc


def _reject_symlink(dir_fd: int, name: str) -> None:
    """Reject a symlink or non-regular file at *name* below *dir_fd*."""
    try:
        info = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return
    except OSError as exc:
        raise PathSecurityError(f"cannot inspect path: {name}") from exc
    if stat.S_ISLNK(info.st_mode):
        raise PathSecurityError(f"refusing symlink: {name}")
    if not stat.S_ISREG(info.st_mode):
        raise PathSecurityError(f"not a regular file: {name}")


def _secure_file_at(dir_fd: int, name: str) -> None:
    """Create *name* as a ``0600`` regular file if missing; fix mode if present."""
    create_flags = _O_WRONLY | _O_CREAT | _O_EXCL | _O_NOFOLLOW
    try:
        fd = os.open(name, create_flags, FILE_MODE, dir_fd=dir_fd)
    except FileExistsError:
        try:
            fd = os.open(name, _O_WRONLY | _O_NOFOLLOW, dir_fd=dir_fd)
        except OSError as exc:
            raise PathSecurityError(f"refusing symlink: {name}") from exc
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise PathSecurityError(f"not a regular file: {name}")
            if stat.S_IMODE(os.fstat(fd).st_mode) != FILE_MODE:
                os.fchmod(fd, FILE_MODE)
        finally:
            os.close(fd)
    except OSError as exc:
        raise PathSecurityError(f"cannot create file: {name}") from exc
    else:
        os.close(fd)


def ensure_dir(path: str | Path) -> Path:
    """Create *path* (and missing parents) as a ``0700`` directory, return it.

    Refuses symlinks at any level at or below the data home. Safe to call
    repeatedly and from multiple threads/processes.
    """
    target, parts = _resolve_under_home(path)
    with _open_data_dir(parts):
        pass
    return target


def secure_directory(path: str | Path) -> Path:
    """Create *path* as a ``0700`` directory.

    Defaults that live under the data home go through :func:`ensure_dir`, so
    every intermediate directory is secured and symlinks are rejected.  An
    explicitly supplied directory outside the data home is also created with
    mode ``0700`` without imposing data-home containment; ``..`` components are
    still refused.
    """
    raw = os.fspath(path)
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    if ".." in Path(raw).parts:
        raise PathSecurityError(f"path traversal is not allowed: {raw!r}")
    candidate = Path(os.path.abspath(os.path.expanduser(raw)))
    home = get_data_home()
    if candidate == home or home in candidate.parents:
        return ensure_dir(candidate)
    if candidate.is_symlink():
        raise PathSecurityError(f"refusing symlink directory: {candidate}")
    created = not candidate.exists()
    candidate.mkdir(parents=True, exist_ok=True)
    # Never chmod a pre-existing directory supplied by the caller (e.g. /tmp):
    # only directories we create here are tightened to DIR_MODE.
    if created and stat.S_IMODE(candidate.stat().st_mode) != DIR_MODE:
        candidate.chmod(DIR_MODE)
    return candidate


def ensure_parent(path: str | Path) -> Path:
    """Create the parent directory of a *file* path and secure the file itself.

    Parents are created/fixed to ``0700``; the target file is created (or its
    mode fixed) to ``0600`` without truncating it. This keeps the historical
    ``ensure_parent(path).write_text(...)`` call pattern compatible while
    guaranteeing restrictive permissions on sensitive files. Symlinks are
    rejected instead of followed.
    """
    target, parts = _resolve_under_home(path)
    if not parts:
        raise PathSecurityError("the data home itself is not a file path")
    with _open_data_dir(parts[:-1]) as dir_fd:
        _secure_file_at(dir_fd, parts[-1])
    return target


def write_sensitive_text(
    path: str | Path, data: str, *, encoding: str = "utf-8"
) -> Path:
    """Atomically write *data* to a sensitive file with mode ``0600``.

    The content is written to a unique temp file in the same directory, fsynced
    and then ``os.replace``d into place. A crash or a failing writer therefore
    leaves either the previous complete file or the new complete file — never a
    truncated one. Existing symlinks are rejected; concurrent writers may race
    but each final content is a complete write.
    """
    target, parts = _resolve_under_home(path)
    if not parts:
        raise PathSecurityError("the data home itself is not a file path")
    with _open_data_dir(parts[:-1]) as dir_fd:
        name = parts[-1]
        _reject_symlink(dir_fd, name)
        temp_name = f"{TEMP_PREFIX}{os.getpid()}-{threading.get_ident()}-{uuid.uuid4().hex}"
        flags = _O_WRONLY | _O_CREAT | _O_EXCL | _O_NOFOLLOW
        try:
            fd = os.open(temp_name, flags, FILE_MODE, dir_fd=dir_fd)
        except OSError as exc:
            raise PathSecurityError(f"cannot create temp file for {name}") from exc
        try:
            with os.fdopen(fd, "w", encoding=encoding) as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(temp_name, dir_fd=dir_fd)
            raise
    return target


def atomic_write_text(
    path: str | Path, data: str, *, encoding: str = "utf-8"
) -> Path:
    """Backward-compatible name for :func:`write_sensitive_text`."""
    return write_sensitive_text(path, data, encoding=encoding)


def cleanup_stale_temps(
    path: str | Path, *, max_age_seconds: float = 3600.0
) -> int:
    """Remove atomic-write temp files older than *max_age_seconds*.

    *path* may be a file inside the directory to clean, or the directory itself.
    Temporary files from a process that was killed mid-write are inert (readers
    only open the final file), but this helper removes them during recovery.
    Fresh temp files are left alone so concurrent writers are not disturbed.
    Returns the number of removed files.
    """
    target, parts = _resolve_under_home(path)
    if target.is_dir() and not target.is_symlink():
        dir_parts = parts
    else:
        dir_parts = parts[:-1] if parts else ()
    cutoff = time.time() - max_age_seconds
    with _open_data_dir(dir_parts) as dir_fd:
        removed = 0
        for entry in os.listdir(dir_fd):
            if not entry.startswith(TEMP_PREFIX):
                continue
            try:
                info = os.stat(entry, dir_fd=dir_fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            if stat.S_ISREG(info.st_mode) and info.st_mtime < cutoff:
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(entry, dir_fd=dir_fd)
                    removed += 1
        return removed


# ── Directories ────────────────────────────────────────────────────────────

def get_config_dir() -> Path:
    """Writable copy of the scope/policy configuration."""
    return get_data_path("config")


def get_governance_dir() -> Path:
    """Runtime scope and approval state (tracked files are examples only)."""
    return get_data_path("governance")


def get_state_dir() -> Path:
    return get_data_path("state_manager")


def get_checkpoints_dir() -> Path:
    return get_state_dir() / ".checkpoints"


def get_logs_dir() -> Path:
    return get_data_path("logs")


def get_metrics_dir() -> Path:
    return get_data_path("metrics")


def get_knowledge_dir() -> Path:
    return get_data_path("knowledge")


def get_reports_dir() -> Path:
    return get_data_path("reports")


def get_graphs_dir() -> Path:
    return get_data_path("graphs")


def get_workspace_dir() -> Path:
    return get_data_path("workspace")


def get_artifacts_dir() -> Path:
    return get_workspace_dir() / "artifacts"


def get_javascript_dir() -> Path:
    return get_workspace_dir() / "javascript"


def get_sessions_dir() -> Path:
    return get_data_path("session_recordings")


def get_snapshots_dir() -> Path:
    return get_data_path("session_snapshots")


def get_journals_dir() -> Path:
    return get_data_path("execution_engine") / "execution_journal"


def get_exports_dir() -> Path:
    return get_data_path("exports")


# ── Files ──────────────────────────────────────────────────────────────────

def get_scope_path() -> Path:
    return get_governance_dir() / "scope.json"


def get_action_policy_path() -> Path:
    return get_governance_dir() / "action_policy.json"


def get_pending_approval_path() -> Path:
    return get_governance_dir() / "pending_approval.md"


def get_planner_state_path() -> Path:
    return get_data_path("planner") / "planner_state.json"


def get_audit_log_path() -> Path:
    return get_logs_dir() / "session_audit.log"


def get_findings_report_path() -> Path:
    return get_reports_dir() / "findings_report.json"


def get_parameter_intelligence_report_path() -> Path:
    return get_reports_dir() / "parameter_intelligence_report.json"


def get_campaign_report_path() -> Path:
    return get_reports_dir() / "campaign_report.json"


def get_attack_graph_path() -> Path:
    return get_graphs_dir() / "attack_graph.json"


def get_kill_switch_path() -> Path:
    return get_data_path("SYSTEM_PAUSED")


def get_patterns_path() -> Path:
    return get_knowledge_dir() / "patterns.json"
