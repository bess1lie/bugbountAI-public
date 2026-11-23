"""Core models for the state layer.

The module is intentionally dependency-free: it is imported by nearly every
other subsystem (including dashboard helpers and event models), so it must not
pull in runtime components and must never create files on import.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Mapping


def utcnow() -> str:
    """UTC timestamp in ISO-8601 format (the canonical state timestamp)."""

    return datetime.now(timezone.utc).isoformat()


class Role(str, Enum):
    """Roles allowed to mutate state files."""

    ANALYST = "Analyst"
    PLANNER = "Planner"
    RECOVERY = "Recovery"
    RESEARCHER = "Researcher"
    REVIEWER = "Reviewer"
    VALIDATOR = "Validator"
    REPORTER = "Reporter"

    @classmethod
    def coerce(cls, value: Any) -> "Role":
        if isinstance(value, cls):
            return value
        if isinstance(value, str):
            for role in cls:
                if role.value.lower() == value.strip().lower():
                    return role
        raise ValueError(f"Unknown role: {value!r}")


class TaskStatus(str, Enum):
    PENDING = "PENDING"
    PLANNED = "PLANNED"
    SELECTED = "SELECTED"
    IN_PROGRESS = "IN_PROGRESS"
    RUNNING = "RUNNING"
    AWAITING_APPROVAL = "AWAITING_APPROVAL"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    EXHAUSTED = "EXHAUSTED"
    REJECTED = "REJECTED"
    CANCELLED = "CANCELLED"


class ChangeType(str, Enum):
    SET = "SET"
    STATUS_TRANSITION = "STATUS_TRANSITION"
    RESTORE_FROM_CHECKPOINT = "RESTORE_FROM_CHECKPOINT"


class AssetFSM(str, Enum):
    NEW = "NEW"
    RECON = "RECON"
    ENUMERATION = "ENUMERATION"
    VALIDATION = "VALIDATION"
    POC_READY = "POC_READY"
    ARCHIVED = "ARCHIVED"
    BLOCKED_SCOPE = "BLOCKED_SCOPE"
    DUPLICATE_KNOWN = "DUPLICATE_KNOWN"
    NO_REPEAT = "NO_REPEAT"
    HARD_FAIL = "HARD_FAIL"


TERMINAL_ASSET_STATES = frozenset(
    s.value
    for s in (
        AssetFSM.ARCHIVED,
        AssetFSM.BLOCKED_SCOPE,
        AssetFSM.DUPLICATE_KNOWN,
        AssetFSM.NO_REPEAT,
        AssetFSM.HARD_FAIL,
    )
)

_ASSET_TRANSITIONS: dict[AssetFSM, frozenset[AssetFSM]] = {
    AssetFSM.NEW: frozenset({AssetFSM.RECON, AssetFSM.BLOCKED_SCOPE,
                             AssetFSM.DUPLICATE_KNOWN, AssetFSM.NO_REPEAT}),
    AssetFSM.RECON: frozenset({AssetFSM.ENUMERATION, AssetFSM.BLOCKED_SCOPE,
                               AssetFSM.ARCHIVED, AssetFSM.NO_REPEAT}),
    AssetFSM.ENUMERATION: frozenset({AssetFSM.VALIDATION, AssetFSM.BLOCKED_SCOPE,
                                     AssetFSM.ARCHIVED, AssetFSM.NO_REPEAT}),
    AssetFSM.VALIDATION: frozenset({AssetFSM.POC_READY, AssetFSM.ARCHIVED,
                                    AssetFSM.NO_REPEAT, AssetFSM.HARD_FAIL}),
    AssetFSM.POC_READY: frozenset({AssetFSM.ARCHIVED, AssetFSM.NO_REPEAT}),
}


class ProgramFSM(str, Enum):
    PENDING_SETUP = "PENDING_SETUP"
    HUNTING = "HUNTING"
    COOLDOWN = "COOLDOWN"
    SCOPE_LOST = "SCOPE_LOST"
    REVIEW = "REVIEW"


_PROGRAM_TRANSITIONS: dict[ProgramFSM, frozenset[ProgramFSM]] = {
    ProgramFSM.PENDING_SETUP: frozenset({ProgramFSM.HUNTING}),
    ProgramFSM.HUNTING: frozenset({ProgramFSM.COOLDOWN, ProgramFSM.SCOPE_LOST,
                                   ProgramFSM.REVIEW}),
    ProgramFSM.COOLDOWN: frozenset({ProgramFSM.HUNTING, ProgramFSM.PENDING_SETUP}),
    ProgramFSM.SCOPE_LOST: frozenset({ProgramFSM.PENDING_SETUP}),
    ProgramFSM.REVIEW: frozenset({ProgramFSM.HUNTING, ProgramFSM.PENDING_SETUP}),
}


class HypothesisStatus(str, Enum):
    PROPOSED = "PROPOSED"
    NEEDS_MORE_EVIDENCE = "NEEDS_MORE_EVIDENCE"
    TESTED_POSITIVE = "TESTED_POSITIVE"
    TESTED_NEGATIVE = "TESTED_NEGATIVE"
    CONFIRMED = "CONFIRMED"
    REJECTED = "REJECTED"
    REPORTED = "REPORTED"
    ORPHANED = "ORPHANED"


_HYPOTHESIS_TRANSITIONS: dict[HypothesisStatus, frozenset[HypothesisStatus]] = {
    HypothesisStatus.PROPOSED: frozenset({
        HypothesisStatus.NEEDS_MORE_EVIDENCE, HypothesisStatus.TESTED_POSITIVE,
        HypothesisStatus.TESTED_NEGATIVE, HypothesisStatus.REJECTED,
        HypothesisStatus.ORPHANED,
    }),
    HypothesisStatus.NEEDS_MORE_EVIDENCE: frozenset({
        HypothesisStatus.PROPOSED, HypothesisStatus.TESTED_POSITIVE,
        HypothesisStatus.TESTED_NEGATIVE, HypothesisStatus.REJECTED,
        HypothesisStatus.ORPHANED,
    }),
    HypothesisStatus.TESTED_POSITIVE: frozenset({
        HypothesisStatus.CONFIRMED, HypothesisStatus.REJECTED,
        HypothesisStatus.NEEDS_MORE_EVIDENCE, HypothesisStatus.ORPHANED,
    }),
    HypothesisStatus.TESTED_NEGATIVE: frozenset({
        HypothesisStatus.REJECTED, HypothesisStatus.NEEDS_MORE_EVIDENCE,
        HypothesisStatus.ORPHANED,
    }),
    HypothesisStatus.CONFIRMED: frozenset({
        HypothesisStatus.REPORTED, HypothesisStatus.ORPHANED,
    }),
    HypothesisStatus.REJECTED: frozenset({HypothesisStatus.ORPHANED}),
    HypothesisStatus.REPORTED: frozenset({HypothesisStatus.ORPHANED}),
}


def _coerce_enum(enum_cls: type[Enum], value: Any) -> Enum | None:
    if isinstance(value, enum_cls):
        return value
    if isinstance(value, str):
        try:
            return enum_cls(value)
        except ValueError:
            return None
    return None


def validate_asset_fsm_transition(old: Any, new: Any) -> bool:
    """True only for explicitly allowed asset lifecycle transitions."""

    old_enum = _coerce_enum(AssetFSM, old)
    new_enum = _coerce_enum(AssetFSM, new)
    if old_enum is None or new_enum is None:
        return False
    return new_enum in _ASSET_TRANSITIONS.get(old_enum, frozenset())


def validate_program_fsm_transition(old: Any, new: Any) -> bool:
    old_enum = _coerce_enum(ProgramFSM, old)
    new_enum = _coerce_enum(ProgramFSM, new)
    if old_enum is None or new_enum is None:
        return False
    return new_enum in _PROGRAM_TRANSITIONS.get(old_enum, frozenset())


def validate_hypothesis_status_transition(old: Any, new: Any) -> bool:
    old_enum = _coerce_enum(HypothesisStatus, old)
    new_enum = _coerce_enum(HypothesisStatus, new)
    if old_enum is None or new_enum is None:
        return False
    return new_enum in _HYPOTHESIS_TRANSITIONS.get(old_enum, frozenset())


@dataclass
class AuditEntry:
    """A single append-only audit record.

    ``prev_revision`` is the revision of the file before the change;
    ``prev_value_ref``/``new_value_ref`` hold compact value references
    (scalar values are stored verbatim, larger values as short JSON).
    """

    ts: str = field(default_factory=utcnow)
    revision: int = 0
    changed_by_role: str = Role.RECOVERY.value
    file: str = ""
    field_path: str = ""
    change_type: str = ChangeType.SET.value
    prev_value_ref: Any = None
    new_value_ref: Any = None
    reason: str = ""
    evidence_link: str | None = None
    prev_revision: int | None = None
    prev_value: Any = None
    new_value: Any = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ts": self.ts,
            "revision": self.revision,
            "changed_by_role": self.changed_by_role,
            "file": self.file,
            "field_path": self.field_path,
            "change_type": self.change_type,
            "prev_value_ref": self.prev_value_ref,
            "new_value_ref": self.new_value_ref,
            "reason": self.reason,
            "evidence_link": self.evidence_link,
            "prev_revision": self.prev_revision,
            "prev_value": self.prev_value,
            "new_value": self.new_value,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "AuditEntry":
        payload = dict(data)
        allowed = set(cls.__dataclass_fields__)
        return cls(**{k: v for k, v in payload.items() if k in allowed})

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), default=str)
