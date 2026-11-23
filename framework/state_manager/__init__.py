"""State layer public API."""

from framework.state_manager.checkpoint import (
    get_last_checkpoint,
    list_checkpoints,
    load_checkpoint,
    restore_checkpoint,
)
from framework.state_manager.fp_log import FPLogManager
from framework.state_manager.manager import (
    InvariantViolationError,
    RolePermissionError,
    StateManager,
    StickyAlertError,
)
from framework.state_manager.models import (
    AssetFSM,
    AuditEntry,
    ChangeType,
    HypothesisStatus,
    ProgramFSM,
    Role,
    TaskStatus,
    TERMINAL_ASSET_STATES,
    utcnow,
    validate_asset_fsm_transition,
    validate_hypothesis_status_transition,
    validate_program_fsm_transition,
)
from framework.state_manager.schema import (
    STATE_FILE_SCHEMAS,
    STATED_FILE_SCHEMAS,
    validate_file_schema,
)

__all__ = [
    "AssetFSM",
    "AuditEntry",
    "ChangeType",
    "FPLogManager",
    "HypothesisStatus",
    "InvariantViolationError",
    "ProgramFSM",
    "Role",
    "RolePermissionError",
    "STATE_FILE_SCHEMAS",
    "STATED_FILE_SCHEMAS",
    "StateManager",
    "StickyAlertError",
    "TERMINAL_ASSET_STATES",
    "TaskStatus",
    "get_last_checkpoint",
    "list_checkpoints",
    "load_checkpoint",
    "restore_checkpoint",
    "utcnow",
    "validate_asset_fsm_transition",
    "validate_file_schema",
    "validate_hypothesis_status_transition",
    "validate_program_fsm_transition",
]
