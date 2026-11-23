"""Advisory schema definitions for state files.

Validation is deliberately non-blocking: recovery sometimes has to write a
partially repaired state, so :meth:`StateManager.write` records but ignores
the errors returned here.
"""

from __future__ import annotations

from typing import Any, Mapping

STATE_FILE_SCHEMAS: dict[str, tuple[str, ...]] = {
    "current_state.json": (
        "schema_version", "revision", "description", "current_program",
        "current_target", "workflow_stage", "active_surface", "current_task",
        "current_hypothesis", "planner_status", "selected_action",
        "pending_action", "fatigue", "session_context", "alerts",
    ),
    "research_state.json": (
        "schema_version", "revision", "description", "assets",
        "surface_inventory", "attack_graph", "technologies",
        "workflow_progress", "checklist", "coverage", "session_history_refs",
    ),
    "hypothesis_state.json": (
        "schema_version", "revision", "description", "hypotheses",
        "indexes", "status_enum",
    ),
    "task_queue.json": (
        "schema_version", "revision", "description", "queue",
        "status_enum", "ordering", "limits",
    ),
    "targets.json": ("schema_version", "revision", "targets"),
    "session_state.json": ("schema_version", "revision"),
    "technique_usage.json": ("schema_version", "revision"),
    "exploit_state.json": ("schema_version", "revision"),
}

# Historical spelling kept for compatibility with older callers/docs.
STATED_FILE_SCHEMAS = STATE_FILE_SCHEMAS


def validate_file_schema(file_name: str, data: Any) -> list[str]:
    """Return human-readable errors for missing required top-level fields.

    Unknown files have no declared schema and are always valid. Non-dict
    payloads are reported as a single error instead of raising.
    """

    required = STATE_FILE_SCHEMAS.get(file_name)
    if required is None:
        return []
    if not isinstance(data, Mapping):
        return [f"{file_name}: expected a JSON object, got {type(data).__name__}"]

    errors: list[str] = []
    for field_name in required:
        if field_name not in data:
            errors.append(f"{file_name}: missing required field '{field_name}'")
    return errors
