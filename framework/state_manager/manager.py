"""StateManager — the single gateway for state file I/O.

Guarantees: atomic writes (staging + rename), audit trail, role-based write
permissions, advisory schema validation and a small set of cross-file
invariants.  There are no module-level side effects: constructing a manager
never creates directories.
"""

from __future__ import annotations

import json
import logging
import os
import stat
from pathlib import Path
from typing import Any, Mapping

from framework.state_manager.checkpoint import (
    create_checkpoint as _create_checkpoint,
    get_last_checkpoint,
    restore_checkpoint as _restore_checkpoint,
)
from framework.state_manager.models import (
    AuditEntry,
    ChangeType,
    Role,
    TERMINAL_ASSET_STATES,
    utcnow,
)
from framework.state_manager.schema import validate_file_schema
from framework.paths import get_logs_dir, get_state_dir

logger = logging.getLogger(__name__)


def _fix_mode(path: Path, mode: int) -> None:
    """Fix permissions on state files/dirs, including explicitly supplied paths."""
    try:
        if stat.S_IMODE(path.stat().st_mode) != mode:
            path.chmod(mode)
    except OSError as exc:
        logger.debug("Cannot set mode %o on %s: %s", mode, path, exc)


CURRENT_STATE_FILE = "current_state.json"
MAIN_STATE_FILES = (
    CURRENT_STATE_FILE,
    "research_state.json",
    "hypothesis_state.json",
    "task_queue.json",
)

# Roles permitted to write each canonical state file. Files not listed here
# are subsystem-internal and may be written by any registered role.
ROLE_WRITE_MATRIX: dict[str, frozenset[Role]] = {
    CURRENT_STATE_FILE: frozenset({
        Role.PLANNER, Role.VALIDATOR, Role.REPORTER, Role.REVIEWER, Role.RECOVERY,
    }),
    "research_state.json": frozenset({
        Role.RESEARCHER, Role.ANALYST, Role.VALIDATOR, Role.REVIEWER, Role.RECOVERY,
    }),
    "hypothesis_state.json": frozenset({
        Role.ANALYST, Role.VALIDATOR, Role.REPORTER, Role.REVIEWER, Role.RECOVERY,
    }),
    "task_queue.json": frozenset({
        Role.PLANNER, Role.ANALYST, Role.VALIDATOR, Role.REVIEWER, Role.RECOVERY,
    }),
    "targets.json": frozenset({
        Role.PLANNER, Role.ANALYST, Role.VALIDATOR, Role.REVIEWER, Role.RECOVERY,
    }),
    "runtime_events.json": frozenset({Role.ANALYST, Role.RECOVERY}),
    "runtime_health.json": frozenset({Role.ANALYST, Role.RECOVERY}),
    "exploit_state.json": frozenset({Role.REVIEWER, Role.RECOVERY}),
}

VALID_HYPOTHESIS_STATUSES = frozenset({
    "pending", "tested", "suspicion", "high_probability", "confirmed", "rejected",
    "PROPOSED", "NEEDS_MORE_EVIDENCE", "TESTED_POSITIVE", "TESTED_NEGATIVE",
    "CONFIRMED", "REJECTED", "REPORTED", "ORPHANED",
})


class StateManagerError(Exception):
    """Base class for state layer failures."""


class RolePermissionError(StateManagerError):
    """The role is not allowed to write the requested state file."""


class InvariantViolationError(StateManagerError):
    """A write would leave state in a forbidden configuration."""


class StickyAlertError(InvariantViolationError):
    """A sticky alert (e.g. scope_lost) blocks writes by non-recovery roles."""


def _nested_get(data: Any, field_path: str) -> Any:
    cursor = data
    for part in field_path.split("."):
        if not isinstance(cursor, Mapping) or part not in cursor:
            return None
        cursor = cursor[part]
    return cursor


def _nested_set(data: dict[str, Any], field_path: str, value: Any) -> None:
    parts = [p for p in field_path.split(".") if p]
    if not parts:
        return
    cursor: dict[str, Any] = data
    for part in parts[:-1]:
        child = cursor.get(part)
        if not isinstance(child, dict):
            child = {}
            cursor[part] = child
        cursor = child
    cursor[parts[-1]] = value


def _value_ref(value: Any) -> Any:
    """Compact audit reference: scalars verbatim, composite values summarised."""

    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    try:
        text = json.dumps(value, default=str)
    except (TypeError, ValueError):
        return str(value)
    return text if len(text) <= 200 else text[:197] + "..."


class StateManager:
    def __init__(
        self,
        state_dir: str | Path | None = None,
        audit_log: str | Path | None = None,
    ) -> None:
        self.state_dir = Path(state_dir) if state_dir is not None else get_state_dir()
        self.audit_log = Path(audit_log) if audit_log is not None else get_logs_dir() / "audit_log"

    # ── Low-level helpers ──────────────────────────────────────────────────

    def _path(self, file_name: str | Path) -> Path:
        path = Path(file_name)
        return path if path.is_absolute() else self.state_dir / path

    def _write_raw(self, file_name: str, data: Any) -> None:
        """Write bytes to a state file without audit/revision side effects."""

        target = self._path(file_name)
        target.parent.mkdir(parents=True, exist_ok=True)
        _fix_mode(target.parent, 0o700)
        staging_dir = target.parent / ".staging"
        staging_dir.mkdir(parents=True, exist_ok=True)
        _fix_mode(staging_dir, 0o700)
        staging = staging_dir / f"{target.name}.staging.tmp"
        staging.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
        _fix_mode(staging, 0o600)
        os.replace(staging, target)
        _fix_mode(target, 0o600)

    @staticmethod
    def _normalise_role(role: Any) -> Role:
        if role is None:
            return Role.RECOVERY
        if isinstance(role, Role):
            return role
        try:
            return Role.coerce(role)
        except ValueError as exc:
            raise RolePermissionError(str(exc)) from exc

    @staticmethod
    def _is_scope_lost_sticky(data: Any) -> bool:
        if not isinstance(data, Mapping):
            return False
        alerts = data.get("alerts")
        if not isinstance(alerts, Mapping) or alerts.get("scope_lost") is not True:
            return False
        workflow = data.get("workflow_stage")
        program_fsm = workflow.get("program_fsm") if isinstance(workflow, Mapping) else None
        return program_fsm != "SCOPE_LOST"

    def _check_role_permission(self, file_name: str, role: Role) -> None:
        if role == Role.RECOVERY:
            return  # Recovery may repair any file.
        allowed = ROLE_WRITE_MATRIX.get(file_name)
        if allowed is not None and role not in allowed:
            raise RolePermissionError(
                f"Role {role.value} may not write {file_name}"
            )

    def _check_invariants(self, file_name: str, data: Any) -> list[str]:
        errors: list[str] = []
        if file_name != CURRENT_STATE_FILE or not isinstance(data, Mapping):
            return errors

        if self._is_scope_lost_sticky(data):
            errors.append("scope_lost alert requires program_fsm=SCOPE_LOST")

        target = data.get("current_target")
        if isinstance(target, Mapping) and target.get("asset_id"):
            fsm_state = target.get("fsm_state")
            if fsm_state in TERMINAL_ASSET_STATES:
                errors.append(f"current target is in terminal state {fsm_state}")

        hypothesis = data.get("current_hypothesis")
        if isinstance(hypothesis, Mapping) and hypothesis.get("hypothesis_id"):
            status = hypothesis.get("status")
            if isinstance(status, Mapping):
                status = status.get("current")
            if status is not None and status not in VALID_HYPOTHESIS_STATUSES:
                errors.append(f"invalid current hypothesis status {status!r}")

        return errors

    def _append_audit(self, entry: AuditEntry | Mapping[str, Any]) -> None:
        if isinstance(entry, AuditEntry):
            payload = entry.to_dict()
        else:
            payload = dict(entry)
        self.audit_log.parent.mkdir(parents=True, exist_ok=True)
        _fix_mode(self.audit_log.parent, 0o700)
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(self.audit_log, flags, 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, default=str) + "\n")
        _fix_mode(self.audit_log, 0o600)

    # ── Read API ───────────────────────────────────────────────────────────

    def read(self, file_name: str | Path) -> Any:
        """Read a state file; return an empty object for missing/corrupt files.

        Returning ``{}`` (rather than ``None``) keeps simple callers that do
        ``data.get(...)`` safe.  Recovery detects missing files by checking the
        file path directly, so this does not hide boot failures.
        """

        try:
            data = json.loads(self._path(file_name).read_text(encoding="utf-8"))
            return data if data is not None else {}
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
            return {}

    def read_field(self, file_name: str, field_path: str) -> Any | None:
        return _nested_get(self.read(file_name), field_path)

    def get(self, file_name: str, field_path: str | None = None, default: Any = None) -> Any:
        if field_path is None:
            data = self.read(file_name)
            return default if data is None else data
        value = self.read_field(file_name, field_path)
        return default if value is None else value

    def get_required(self, file_name: str, field_path: str | None = None) -> Any:
        value = self.get(file_name, field_path) if field_path else self.read(file_name)
        if value is None:
            raise KeyError(f"Missing required state field: {file_name}:{field_path or '<file>'}")
        return value

    def get_revision(self, file_name: str) -> int:
        data = self.read(file_name)
        if not isinstance(data, Mapping):
            return 0
        try:
            return int(data.get("revision") or 0)
        except (TypeError, ValueError):
            return 0

    def get_audit_trail(self, limit: int | None = None) -> list[AuditEntry]:
        try:
            lines = self.audit_log.read_text(encoding="utf-8").splitlines()
        except (OSError, UnicodeDecodeError):
            return []
        entries: list[AuditEntry] = []
        for line in lines:
            try:
                parsed = json.loads(line)
            except (json.JSONDecodeError, ValueError):
                continue  # malformed lines are warnings, not fatal
            if isinstance(parsed, dict):
                entries.append(AuditEntry.from_dict(parsed))
        if limit is not None and limit >= 0:
            return entries[-limit:] if limit else []
        return entries

    # ── Write API ──────────────────────────────────────────────────────────

    def write(
        self,
        file_name: str,
        data: Any,
        role: Any = None,
        reason: str = "",
        *,
        skip_invariants: bool = False,
        evidence_link: str | None = None,
        change_type: Any = None,
        prev_value_ref: Any = None,
        new_value_ref: Any = None,
        **_kwargs: Any,
    ) -> bool:
        """Atomically persist a state file after permission/invariant checks."""

        normalised_role = self._normalise_role(role)
        self._check_role_permission(file_name, normalised_role)

        if file_name == CURRENT_STATE_FILE and self._is_scope_lost_sticky(data):
            if normalised_role != Role.RECOVERY:
                raise StickyAlertError(
                    "scope_lost alert is sticky: only Recovery may modify state "
                    "until it is cleared"
                )

        if not skip_invariants:
            errors = self._check_invariants(file_name, data)
            if errors:
                raise InvariantViolationError("; ".join(errors))

        # Advisory only: recovery writes are allowed to violate the schema.
        schema_errors = validate_file_schema(file_name, data)
        if schema_errors:
            logger.debug("Advisory schema errors for %s: %s", file_name, schema_errors)

        prev_revision = 0
        if isinstance(data, dict):
            try:
                prev_revision = int(data.get("revision") or 0)
            except (TypeError, ValueError):
                prev_revision = 0
            if "revision" in data or file_name in MAIN_STATE_FILES:
                data["revision"] = prev_revision + 1
            new_revision = int(data.get("revision") or 0) if "revision" in data else prev_revision + 1
        else:
            new_revision = self.get_revision(file_name) + 1

        self._write_raw(file_name, data)

        if change_type is None:
            change_type = ChangeType.SET.value
        elif isinstance(change_type, ChangeType):
            change_type = change_type.value

        self._append_audit(AuditEntry(
            ts=utcnow(),
            revision=new_revision,
            changed_by_role=normalised_role.value,
            file=file_name,
            field_path="",
            change_type=str(change_type),
            prev_value_ref=prev_value_ref,
            new_value_ref=new_value_ref if new_value_ref is not None else _value_ref(data),
            reason=reason,
            evidence_link=evidence_link,
            prev_revision=prev_revision,
        ))
        return True

    def update_field(
        self,
        file_name: str,
        field_path: str,
        value: Any,
        role: Any = None,
        reason: str = "",
        *,
        skip_invariants: bool | None = None,
        evidence_link: str | None = None,
    ) -> bool:
        data = self.read(file_name)
        if not isinstance(data, dict):
            data = {}
        prev_value = _nested_get(data, field_path)
        _nested_set(data, field_path, value)

        normalised_role = self._normalise_role(role)
        if skip_invariants is None:
            skip_invariants = normalised_role == Role.RECOVERY
        change_type = (
            ChangeType.STATUS_TRANSITION
            if "fsm" in field_path.lower() or "status" in field_path.lower()
            else ChangeType.SET
        )
        return self.write(
            file_name, data, normalised_role, reason=reason,
            skip_invariants=skip_invariants, evidence_link=evidence_link,
            change_type=change_type.value, prev_value_ref=_value_ref(prev_value),
            new_value_ref=_value_ref(value),
        )

    def clear_field(self, file_name: str, field_path: str, role: Any = None,
                    reason: str = "", **kwargs: Any) -> bool:
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("clear_field requires a non-empty reason")
        return self.update_field(file_name, field_path, None, role, reason=reason, **kwargs)

    def append_to_array(self, file_name: str, field_path: str, item: Any,
                        role: Any = None, reason: str = "", **kwargs: Any) -> bool:
        data = self.read(file_name)
        if not isinstance(data, dict):
            data = {}
        current = _nested_get(data, field_path)
        array = current if isinstance(current, list) else []
        array.append(item)
        _nested_set(data, field_path, array)
        normalised_role = self._normalise_role(role)
        skip = kwargs.pop("skip_invariants", normalised_role == Role.RECOVERY)
        return self.write(file_name, data, normalised_role, reason=reason,
                          skip_invariants=skip, **kwargs)

    def set(self, file_name: str, value: Any = None, field_path: str | None = None,
            role: Any = None, reason: str = "") -> bool:
        if field_path is not None:
            return self.update_field(file_name, field_path, value, role, reason=reason)
        return self.write(file_name, value if isinstance(value, dict) else {"value": value},
                          role or Role.RECOVERY, reason=reason, skip_invariants=True)

    # ── Validation / maintenance ──────────────────────────────────────────

    def validate(self, file_name: str | None = None) -> list[str]:
        if file_name is not None:
            return validate_file_schema(file_name, self.read(file_name))
        errors: list[str] = []
        for name in (*MAIN_STATE_FILES, "targets.json"):
            errors.extend(validate_file_schema(name, self.read(name)))
        return errors

    def reset(self, file_name: str | None = None) -> None:
        if file_name is not None:
            path = self._path(file_name)
            if path.exists():
                path.unlink()
            return
        for path in self.state_dir.glob("*.json"):
            path.unlink()

    # ── Checkpoints ────────────────────────────────────────────────────────

    def create_checkpoint(self, trigger: str = "manual") -> dict[str, Any]:
        return _create_checkpoint(self.state_dir, trigger=trigger, state_manager=self)

    def create_snapshot(self, trigger: str = "manual") -> dict[str, Any]:
        return self.create_checkpoint(trigger)

    def restore_checkpoint(self, checkpoint_id: str | None = None) -> dict[str, Any] | None:
        checkpoint = _restore_checkpoint(
            self.state_dir, checkpoint_id=checkpoint_id, state_manager=self,
        )
        if checkpoint is not None:
            self._append_audit(AuditEntry(
                ts=utcnow(),
                revision=self.get_revision(CURRENT_STATE_FILE),
                changed_by_role=Role.RECOVERY.value,
                file=CURRENT_STATE_FILE,
                field_path="",
                change_type=ChangeType.RESTORE_FROM_CHECKPOINT.value,
                prev_value_ref=None,
                new_value_ref=checkpoint["checkpoint_id"],
                reason="Restored from checkpoint",
            ))
        return checkpoint

    def get_latest(self) -> dict[str, Any] | None:
        return get_last_checkpoint(self.state_dir)


# Re-exported checkpoint helpers for convenience.
__all__ = [
    "StateManager",
    "StateManagerError",
    "RolePermissionError",
    "InvariantViolationError",
    "StickyAlertError",
    "ROLE_WRITE_MATRIX",
    "get_last_checkpoint",
]
