"""Checkpoint creation, discovery and restoration.

Checkpoint artifacts live in ``<state_dir>/.checkpoints``.  A small pointer
file records the most recent checkpoint; if it is missing, corrupt, or points
at an unreadable snapshot, restoration falls back to the newest valid
checkpoint found on disk.
"""

from __future__ import annotations

import json
import os
import uuid
from pathlib import Path
from typing import Any

from framework.state_manager.models import utcnow

POINTER_FILE = "last_checkpoint_pointer"


def _checkpoint_dir(state_dir: str | Path) -> Path:
    return Path(state_dir) / ".checkpoints"


def _read_json(path: Path) -> Any | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return None


def _write_json(path: Path, data: Any) -> None:
    """Atomic JSON write (checkpoint artifacts are not SSOT state files)."""

    path.parent.mkdir(parents=True, exist_ok=True)
    staging = path.with_name(f".{path.name}.staging.tmp")
    staging.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
    try:
        path.parent.chmod(0o700)
        staging.chmod(0o600)
    except OSError:
        pass
    os.replace(staging, path)
    try:
        path.chmod(0o600)
    except OSError:
        pass


def _is_checkpoint(data: Any) -> bool:
    return isinstance(data, dict) and bool(data.get("checkpoint_id"))


def _checkpoint_sort_key(checkpoint: dict[str, Any]) -> tuple[str, str]:
    return (str(checkpoint.get("created_at") or ""), str(checkpoint.get("checkpoint_id") or ""))


def _snapshot_files(state_dir: Path) -> dict[str, Any]:
    snapshot: dict[str, Any] = {}
    if not state_dir.is_dir():
        return snapshot
    for path in sorted(state_dir.glob("*.json")):
        data = _read_json(path)
        if data is not None:
            snapshot[path.name] = data
    return snapshot


def _new_checkpoint_id(trigger: str) -> str:
    return f"{utcnow().replace(':', '').replace('+', 'p')}-{uuid.uuid4().hex[:8]}-{trigger[:16]}"


def create_checkpoint(
    state_dir: str | Path,
    trigger: str = "manual",
    state_manager: Any | None = None,
    files: list[str] | None = None,
) -> dict[str, Any]:
    """Capture all state files and persist a consistent checkpoint record."""

    directory = Path(state_dir)
    cp_dir = _checkpoint_dir(directory)

    if files is not None:
        snapshot: dict[str, Any] = {}
        for name in files:
            data = _read_json(directory / name)
            if data is not None:
                snapshot[name] = data
    elif state_manager is not None and hasattr(state_manager, "read"):
        snapshot = {}
        for path in sorted(directory.glob("*.json")):
            try:
                data = state_manager.read(path.name)
            except Exception:
                data = _read_json(path)
            if data is not None:
                snapshot[path.name] = data
    else:
        snapshot = _snapshot_files(directory)

    current = snapshot.get("current_state.json", {})
    revision = current.get("revision", 0) if isinstance(current, dict) else 0
    checkpoint: dict[str, Any] = {
        "checkpoint_id": _new_checkpoint_id(trigger),
        "created_at": utcnow(),
        "trigger": trigger,
        "consistent": True,
        "revision": revision,
        "revisions": {
            name: (data.get("revision", 0) if isinstance(data, dict) else 0)
            for name, data in snapshot.items()
        },
        "snapshot": snapshot,
    }

    _write_json(cp_dir / f"{checkpoint['checkpoint_id']}.json", checkpoint)
    _write_json(cp_dir / POINTER_FILE, {"checkpoint_id": checkpoint["checkpoint_id"]})
    return checkpoint


def load_checkpoint(state_dir: str | Path, checkpoint_id: str | None = None) -> dict[str, Any] | None:
    """Load a checkpoint by id, or follow the pointer; never raises."""

    cp_dir = _checkpoint_dir(state_dir)
    target_id = checkpoint_id
    if not target_id:
        pointer = _read_json(cp_dir / POINTER_FILE)
        if isinstance(pointer, dict):
            target_id = pointer.get("checkpoint_id")
    if not target_id or not isinstance(target_id, str):
        return None
    data = _read_json(cp_dir / f"{target_id}.json")
    return data if _is_checkpoint(data) else None


def get_last_checkpoint(state_dir: str | Path) -> dict[str, Any] | None:
    """Return the latest checkpoint, preferring the pointer, else the newest file."""

    checkpoint = load_checkpoint(state_dir)
    if checkpoint is not None:
        return checkpoint
    checkpoints = list_checkpoints(state_dir)
    return checkpoints[-1] if checkpoints else None


def list_checkpoints(state_dir: str | Path) -> list[dict[str, Any]]:
    """All readable checkpoints, oldest first; corrupt files are skipped."""

    cp_dir = _checkpoint_dir(state_dir)
    if not cp_dir.is_dir():
        return []
    checkpoints: list[dict[str, Any]] = []
    for path in sorted(cp_dir.glob("*.json")):
        data = _read_json(path)
        if _is_checkpoint(data):
            checkpoints.append(data)
    checkpoints.sort(key=_checkpoint_sort_key)
    return checkpoints


def _write_snapshot_file(
    directory: Path,
    name: str,
    data: Any,
    state_manager: Any | None,
) -> None:
    if state_manager is not None:
        raw_writer = getattr(state_manager, "_write_raw", None)
        if callable(raw_writer):
            raw_writer(name, data)
            return
        writer = getattr(state_manager, "write", None)
        if callable(writer):
            from framework.state_manager.models import Role
            writer(name, data, Role.RECOVERY, reason="checkpoint restore", skip_invariants=True)
            return
    _write_json(directory / name, data)


def restore_checkpoint(
    state_dir: str | Path,
    checkpoint_id: str | None = None,
    state_manager: Any | None = None,
) -> dict[str, Any] | None:
    """Restore a checkpoint, falling back to the newest valid one.

    ``None`` means there was no usable checkpoint (corrupt pointer *and* no
    other valid snapshot), which is a normal outcome on a first boot.
    """

    directory = Path(state_dir)
    cp_dir = _checkpoint_dir(directory)
    checkpoint = load_checkpoint(directory, checkpoint_id)
    if checkpoint is None:
        valid = list_checkpoints(directory)
        if not valid:
            return None
        checkpoint = valid[-1]

    for name, data in (checkpoint.get("snapshot") or {}).items():
        if isinstance(name, str) and not name.startswith("."):
            _write_snapshot_file(directory, name, data, state_manager)

    _write_json(
        cp_dir / POINTER_FILE,
        {"checkpoint_id": checkpoint["checkpoint_id"]},
    )
    return checkpoint
