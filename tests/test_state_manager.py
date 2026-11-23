from __future__ import annotations

import json
from pathlib import Path

import pytest

from framework.state_manager import (
    StateManager, Role, ChangeType, AssetFSM, ProgramFSM, HypothesisStatus,
    RolePermissionError, StickyAlertError, InvariantViolationError,
    validate_asset_fsm_transition, validate_program_fsm_transition,
    validate_hypothesis_status_transition,
    validate_file_schema,
    get_last_checkpoint,
)


def _init_state_files(tmp_path: Path):
    base = tmp_path / "state_manager"
    base.mkdir(parents=True, exist_ok=True)

    files = {
        "current_state.json": {
            "schema_version": "1-structural",
            "revision": 0,
            "description": "test",
            "current_program": {},
            "current_target": {},
            "workflow_stage": {},
            "active_surface": {},
            "current_task": {},
            "current_hypothesis": {},
            "planner_status": {},
            "selected_action": {},
            "pending_action": {},
            "fatigue": {},
            "session_context": {},
            "alerts": {},
        },
        "research_state.json": {
            "schema_version": "1-structural",
            "revision": 0,
            "description": "test",
            "assets": {},
            "surface_inventory": {},
            "attack_graph": {},
            "technologies": {},
            "workflow_progress": {},
            "checklist": {},
            "coverage": {},
            "session_history_refs": {},
        },
        "hypothesis_state.json": {
            "schema_version": "1-structural",
            "revision": 0,
            "description": "test",
            "hypotheses": {},
            "indexes": {},
            "status_enum": {},
        },
        "task_queue.json": {
            "schema_version": "1-structural",
            "revision": 0,
            "description": "test",
            "queue": {"structure": [], "description": "test queue"},
            "status_enum": {},
            "ordering": {},
            "limits": {},
        },
    }
    for name, content in files.items():
        (base / name).write_text(json.dumps(content, indent=2))

    return base, files


def test_read_and_write(tmp_path):
    state_dir, _ = _init_state_files(tmp_path)
    sm = StateManager(state_dir=state_dir, audit_log=str(tmp_path / "logs" / "audit_log"))

    data = sm.read("current_state.json")
    assert data["revision"] == 0

    data["workflow_stage"]["program_fsm"] = "HUNTING"
    sm.write("current_state.json", data, Role.PLANNER, reason="Starting hunt")

    reread = sm.read("current_state.json")
    assert reread["revision"] == 1
    assert reread["workflow_stage"]["program_fsm"] == "HUNTING"


def test_role_permission_denied(tmp_path):
    state_dir, _ = _init_state_files(tmp_path)
    sm = StateManager(state_dir=state_dir, audit_log=str(tmp_path / "logs" / "audit_log"))

    data = sm.read("current_state.json")
    with pytest.raises(RolePermissionError):
        sm.write("current_state.json", data, Role.ANALYST, reason="should fail")

    with pytest.raises(RolePermissionError):
        sm.update_field("current_state.json", "workflow_stage.program_fsm", "HUNTING", Role.RESEARCHER)


def test_update_field(tmp_path):
    state_dir, _ = _init_state_files(tmp_path)
    sm = StateManager(state_dir=state_dir, audit_log=str(tmp_path / "logs" / "audit_log"))

    sm.update_field(
        "current_state.json", "workflow_stage.program_fsm", "HUNTING",
        Role.PLANNER, reason="Starting program",
    )
    data = sm.read("current_state.json")
    assert data["workflow_stage"]["program_fsm"] == "HUNTING"
    assert data["revision"] == 1


def test_update_nested_field(tmp_path):
    state_dir, _ = _init_state_files(tmp_path)
    sm = StateManager(state_dir=state_dir, audit_log=str(tmp_path / "logs" / "audit_log"))

    sm.update_field(
        "current_state.json", "current_target.asset_id", "asset-001",
        Role.PLANNER, reason="Setting target",
    )
    data = sm.read("current_state.json")
    assert data["current_target"]["asset_id"] == "asset-001"


def test_append_to_array(tmp_path):
    state_dir, _ = _init_state_files(tmp_path)
    sm = StateManager(state_dir=state_dir, audit_log=str(tmp_path / "logs" / "audit_log"))

    sm.append_to_array(
        "current_state.json", "current_target.fsm_history",
        {"from": "NEW", "to": "RECON", "at": "now"},
        Role.PLANNER, reason="FSM transition",
    )
    data = sm.read("current_state.json")
    assert len(data["current_target"]["fsm_history"]) == 1
    assert data["revision"] == 1


def test_sticky_alert_blocks_write(tmp_path):
    state_dir, _ = _init_state_files(tmp_path)
    sm = StateManager(state_dir=state_dir, audit_log=str(tmp_path / "logs" / "audit_log"))

    sm.update_field(
        "current_state.json", "alerts.scope_lost", True,
        Role.RECOVERY, reason="Scope lost",
    )

    data = sm.read("current_state.json")
    with pytest.raises(StickyAlertError):
        sm.write("current_state.json", data, Role.PLANNER, reason="should be blocked")


def test_recovery_can_write_during_sticky_alert(tmp_path):
    state_dir, _ = _init_state_files(tmp_path)
    sm = StateManager(state_dir=state_dir, audit_log=str(tmp_path / "logs" / "audit_log"))

    sm.update_field(
        "current_state.json", "alerts.scope_lost", True,
        Role.RECOVERY, reason="Scope lost",
    )

    sm.update_field(
        "current_state.json", "alerts.scope_lost", None,
        Role.RECOVERY, reason="Clearing alert",
        evidence_link="scope.json updated",
    )
    data = sm.read("current_state.json")
    assert data["alerts"].get("scope_lost") is None


def test_audit_trail(tmp_path):
    state_dir, _ = _init_state_files(tmp_path)
    sm = StateManager(state_dir=state_dir, audit_log=str(tmp_path / "logs" / "audit_log"))

    sm.update_field(
        "current_state.json", "workflow_stage.program_fsm", "HUNTING",
        Role.PLANNER, reason="Start",
    )
    sm.update_field(
        "current_state.json", "workflow_stage.program_fsm", "COOLDOWN",
        Role.PLANNER, reason="Cooldown",
    )

    entries = sm.get_audit_trail()
    assert len(entries) == 2
    assert entries[0].changed_by_role == "Planner"
    assert entries[1].changed_by_role == "Planner"
    assert entries[1].new_value_ref == "COOLDOWN"
    assert entries[1].prev_revision == 1


def test_checkpoint_create_and_restore(tmp_path):
    state_dir, _ = _init_state_files(tmp_path)
    sm = StateManager(state_dir=state_dir, audit_log=str(tmp_path / "logs" / "audit_log"))

    sm.update_field(
        "current_state.json", "workflow_stage.program_fsm", "HUNTING",
        Role.PLANNER, reason="Start hunt",
    )

    cp = sm.create_checkpoint(trigger="test")
    assert cp["consistent"] is True
    assert cp["trigger"] == "test"

    last_cp = get_last_checkpoint(state_dir=state_dir)
    assert last_cp is not None
    assert last_cp["checkpoint_id"] == cp["checkpoint_id"]

    restored = sm.restore_checkpoint()
    assert restored is not None


def test_validate_file_schema(tmp_path):
    data = {
        "schema_version": "1-structural",
        "revision": 0,
        "description": "test",
        "current_program": {},
    }
    errors = validate_file_schema("current_state.json", data)
    assert len(errors) > 0

    full_data = {
        "schema_version": "1-structural",
        "revision": 0,
        "description": "test",
        "current_program": {},
        "current_target": {},
        "workflow_stage": {},
        "active_surface": {},
        "current_task": {},
        "current_hypothesis": {},
        "planner_status": {},
        "selected_action": {},
        "pending_action": {},
        "fatigue": {},
        "session_context": {},
        "alerts": {},
    }
    errors = validate_file_schema("current_state.json", full_data)
    assert len(errors) == 0


def test_asset_fsm_transitions():
    assert validate_asset_fsm_transition(AssetFSM.NEW, AssetFSM.RECON) is True
    assert validate_asset_fsm_transition(AssetFSM.NEW, AssetFSM.ENUMERATION) is False
    assert validate_asset_fsm_transition(AssetFSM.ARCHIVED, AssetFSM.RECON) is False
    assert validate_asset_fsm_transition(AssetFSM.RECON, AssetFSM.ENUMERATION) is True
    assert validate_asset_fsm_transition(AssetFSM.VALIDATION, AssetFSM.POC_READY) is True
    assert validate_asset_fsm_transition(AssetFSM.NEW, AssetFSM.BLOCKED_SCOPE) is True


def test_program_fsm_transitions():
    assert validate_program_fsm_transition(ProgramFSM.HUNTING, ProgramFSM.COOLDOWN) is True
    assert validate_program_fsm_transition(ProgramFSM.HUNTING, ProgramFSM.PENDING_SETUP) is False
    assert validate_program_fsm_transition(ProgramFSM.SCOPE_LOST, ProgramFSM.PENDING_SETUP) is True
    assert validate_program_fsm_transition(ProgramFSM.PENDING_SETUP, ProgramFSM.HUNTING) is True


def test_hypothesis_status_transitions():
    assert validate_hypothesis_status_transition(HypothesisStatus.PROPOSED, HypothesisStatus.TESTED_POSITIVE) is True
    assert validate_hypothesis_status_transition(HypothesisStatus.PROPOSED, HypothesisStatus.CONFIRMED) is False
    assert validate_hypothesis_status_transition(HypothesisStatus.TESTED_POSITIVE, HypothesisStatus.CONFIRMED) is True
    assert validate_hypothesis_status_transition(HypothesisStatus.ORPHANED, HypothesisStatus.PROPOSED) is False


def test_read_field(tmp_path):
    state_dir, _ = _init_state_files(tmp_path)
    sm = StateManager(state_dir=state_dir, audit_log=str(tmp_path / "logs" / "audit_log"))
    assert sm.read_field("current_state.json", "schema_version") == "1-structural"
    assert sm.read_field("current_state.json", "nonexistent.path") is None


def test_clear_field_requires_reason(tmp_path):
    state_dir, _ = _init_state_files(tmp_path)
    sm = StateManager(state_dir=state_dir, audit_log=str(tmp_path / "logs" / "audit_log"))

    with pytest.raises(Exception):
        sm.clear_field("current_state.json", "workflow_stage.program_fsm", Role.PLANNER, reason="")


def test_get_revision(tmp_path):
    state_dir, _ = _init_state_files(tmp_path)
    sm = StateManager(state_dir=state_dir, audit_log=str(tmp_path / "logs" / "audit_log"))

    assert sm.get_revision("current_state.json") == 0

    data = sm.read("current_state.json")
    data["workflow_stage"]["program_fsm"] = "HUNTING"
    sm.write("current_state.json", data, Role.PLANNER, reason="update")
    assert sm.get_revision("current_state.json") == 1


def test_invariant_scope_lost_alert_mismatch(tmp_path):
    state_dir, _ = _init_state_files(tmp_path)
    sm = StateManager(state_dir=state_dir, audit_log=str(tmp_path / "logs" / "audit_log"))

    sm.update_field(
        "current_state.json", "alerts.scope_lost", True,
        Role.RECOVERY, reason="scope lost",
    )

    data = sm.read("current_state.json")
    data["workflow_stage"]["program_fsm"] = "HUNTING"
    data["alerts"]["scope_lost"] = True

    with pytest.raises(InvariantViolationError):
        sm.write("current_state.json", data, Role.RECOVERY, reason="should fail invariant", skip_invariants=False)


class TestCheckpointRecovery:
    def test_checkpoint_persists_revision(self, tmp_path):
        state_dir, _ = _init_state_files(tmp_path)
        sm = StateManager(state_dir=state_dir, audit_log=str(tmp_path / "logs" / "audit_log"))

        sm.update_field("current_state.json", "workflow_stage.program_fsm", "HUNTING",
                        Role.PLANNER, reason="start")
        sm.update_field("research_state.json", "assets.structure.test_asset",
                        {"fsm_state": "RECON"}, Role.RESEARCHER, reason="add asset")

        cp = sm.create_checkpoint(trigger="pre_execution")
        assert cp["consistent"] is True

        sm.update_field("current_state.json", "workflow_stage.program_fsm", "COOLDOWN",
                        Role.PLANNER, reason="move to cooldown")

        assert sm.get_revision("current_state.json") >= 2

    def test_checkpoint_restore_preserves_audit_log(self, tmp_path):
        state_dir, _ = _init_state_files(tmp_path)
        audit_path = tmp_path / "logs" / "audit_log"
        sm = StateManager(state_dir=state_dir, audit_log=str(audit_path))

        sm.update_field("current_state.json", "workflow_stage.program_fsm", "HUNTING",
                        Role.PLANNER, reason="start hunt")
        cp = sm.create_checkpoint(trigger="mid_session")
        audit_entries_before = sm.get_audit_trail(limit=100)

        sm.update_field("current_state.json", "workflow_stage.program_fsm", "COOLDOWN",
                        Role.PLANNER, reason="cooldown after hunt")
        restored = sm.restore_checkpoint()
        assert restored is not None
        assert restored["checkpoint_id"] == cp["checkpoint_id"]

        audit_entries_after = sm.get_audit_trail(limit=100)
        assert len(audit_entries_after) >= len(audit_entries_before)
        assert audit_entries_after[-1].change_type == ChangeType.RESTORE_FROM_CHECKPOINT.value

    def test_checkpoint_restore_after_multiple_writes(self, tmp_path):
        state_dir, _ = _init_state_files(tmp_path)
        sm = StateManager(state_dir=state_dir, audit_log=str(tmp_path / "logs" / "audit_log"))

        for i in range(5):
            sm.update_field("current_state.json", "fatigue.counter", i,
                            Role.PLANNER, reason=f"fatigue increment {i}")

        rev_before = sm.get_revision("current_state.json")
        cp = sm.create_checkpoint(trigger="after_5_increments")
        assert cp["consistent"] is True

        sm.update_field("current_state.json", "fatigue.counter", 99,
                        Role.PLANNER, reason="post-checkpoint change")
        assert sm.get_revision("current_state.json") > rev_before

        restored = sm.restore_checkpoint()
        assert restored is not None

        current = sm.read("current_state.json")
        assert current["revision"] >= rev_before

    def test_checkpoint_listing(self, tmp_path):
        state_dir, _ = _init_state_files(tmp_path)
        sm = StateManager(state_dir=state_dir, audit_log=str(tmp_path / "logs" / "audit_log"))

        sm.update_field("current_state.json", "workflow_stage.program_fsm", "HUNTING",
                        Role.PLANNER, reason="start")
        cp1 = sm.create_checkpoint(trigger="cp_1")
        assert cp1["consistent"] is True

        sm.update_field("current_state.json", "workflow_stage.program_fsm", "COOLDOWN",
                        Role.PLANNER, reason="cooldown")
        cp2 = sm.create_checkpoint(trigger="cp_2")
        assert cp2["consistent"] is True

        from framework.state_manager.checkpoint import list_checkpoints
        all_cps = list_checkpoints(state_dir=state_dir)
        ids = [c["checkpoint_id"] for c in all_cps]
        assert cp1["checkpoint_id"] in ids
        assert cp2["checkpoint_id"] in ids

    def test_recovery_write_bypasses_role_permission(self, tmp_path):
        state_dir, _ = _init_state_files(tmp_path)
        sm = StateManager(state_dir=state_dir, audit_log=str(tmp_path / "logs" / "audit_log"))

        data = sm.read("current_state.json")
        data["workflow_stage"]["program_fsm"] = "HUNTING"
        sm.write("current_state.json", data, Role.RECOVERY,
                 reason="recovery bypass test", skip_invariants=True)
        assert sm.get_revision("current_state.json") >= 1

    def test_checkpoint_corrupted_restore_returns_none(self, tmp_path):
        state_dir, _ = _init_state_files(tmp_path)
        sm = StateManager(state_dir=state_dir, audit_log=str(tmp_path / "logs" / "audit_log"))

        sm.update_field("current_state.json", "workflow_stage.program_fsm", "HUNTING",
                        Role.PLANNER, reason="start")
        cp = sm.create_checkpoint(trigger="test")

        cp_dir = state_dir / ".checkpoints"
        for f in cp_dir.glob(f"*{cp['checkpoint_id']}*"):
            if f.is_file():
                f.write_text("{corrupt")

        restored = sm.restore_checkpoint()
        assert restored is None
