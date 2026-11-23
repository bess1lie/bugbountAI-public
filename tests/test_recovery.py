from __future__ import annotations

import json
from pathlib import Path


from framework.recovery import RecoveryManager, RecoveryStatus


SCOPE_VALID = {
    "program": {"id": "test", "name": "Test"},
    "validity": {"starts": None, "ends": None, "version": "1", "status": "ACTIVE"},
    "in_scope": ["*.example.com"],
    "out_of_scope": [],
    "forbidden_techniques": [],
    "allowed_poc_types": [],
    "rate_limits": {"default_rps": 5, "per_host": {}},
    "auth_policy": {"account_required": False, "login_flow_allowed": False, "lockout_threshold": None},
    "third_party_exclusions": [],
    "live_data_policy": {"writes_allowed": False, "destructive_allowed": False},
    "human_confirmation_required_for": [],
}

POLICY_VALID = {
    "version": "1",
    "scope_authority": "governance/scope.json",
    "default": "deny",
    "categories": {
        "autonomous_always": ["passive_recon"],
        "never_even_with_approval": [],
        "requires_human_confirmation": [],
    },
    "rules": [],
}

STATE_TEMPLATE = {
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


def _init_env(tmp_path: Path) -> Path:
    base = tmp_path / "bugbounty"
    dirs = ["governance", "state_manager", "planner", "recovery", "logs"]
    for d in dirs:
        (base / d).mkdir(parents=True, exist_ok=True)

    (base / "governance" / "scope.json").write_text(json.dumps(SCOPE_VALID))
    (base / "governance" / "action_policy.json").write_text(json.dumps(POLICY_VALID))
    (base / "governance" / "pending_approval.md").write_text("")

    for fname in ["current_state.json", "research_state.json", "hypothesis_state.json", "task_queue.json"]:
        (base / "state_manager" / fname).write_text(json.dumps(STATE_TEMPLATE))

    return base


class TestRecovery:
    def test_successful_boot(self, tmp_path):
        base = _init_env(tmp_path)
        mgr = RecoveryManager(base_dir=base, state_dir=base / "state_manager",
                              governance_dir=base / "governance",
                              planner_dir=base / "planner",
                              logs_dir=base / "logs",
                              recovery_dir=base / "recovery")
        result = mgr.boot()
        assert result.status == RecoveryStatus.SUCCESS
        assert not result.manual_attention_required
        assert result.resume_brief is not None
        assert "step_15_hand_control" in result.steps_completed

    def test_halt_missing_directory(self, tmp_path):
        base = tmp_path / "bugbounty"
        (base / "state_manager").mkdir(parents=True)
        mgr = RecoveryManager(base_dir=base, state_dir=base / "state_manager",
                              governance_dir=base / "governance",
                              planner_dir=base / "planner",
                              logs_dir=base / "logs",
                              recovery_dir=base / "recovery")
        result = mgr.boot()
        assert result.status == RecoveryStatus.HALT
        assert result.manual_attention_required
        assert any("governance" in e for e in result.errors)

    def test_halt_missing_state_file(self, tmp_path):
        base = _init_env(tmp_path)
        (base / "state_manager" / "current_state.json").unlink()
        mgr = RecoveryManager(base_dir=base, state_dir=base / "state_manager",
                              governance_dir=base / "governance",
                              planner_dir=base / "planner",
                              logs_dir=base / "logs",
                              recovery_dir=base / "recovery")
        result = mgr.boot()
        assert result.status == RecoveryStatus.HALT

    def test_halt_invalid_scope_json(self, tmp_path):
        base = _init_env(tmp_path)
        (base / "governance" / "scope.json").write_text("not valid json")
        mgr = RecoveryManager(base_dir=base, state_dir=base / "state_manager",
                              governance_dir=base / "governance",
                              planner_dir=base / "planner",
                              logs_dir=base / "logs",
                              recovery_dir=base / "recovery")
        result = mgr.boot()
        assert result.status == RecoveryStatus.HALT
        assert result.failure_class.value == "invalid_scope"

    def test_halt_wrong_policy_default(self, tmp_path):
        base = _init_env(tmp_path)
        policy = dict(POLICY_VALID)
        policy["default"] = "allow"
        (base / "governance" / "action_policy.json").write_text(json.dumps(policy))
        mgr = RecoveryManager(base_dir=base, state_dir=base / "state_manager",
                              governance_dir=base / "governance",
                              planner_dir=base / "planner",
                              logs_dir=base / "logs",
                              recovery_dir=base / "recovery")
        result = mgr.boot()
        assert result.status == RecoveryStatus.HALT
        assert result.failure_class.value == "invalid_governance"

    def test_scope_lost_sets_alert(self, tmp_path):
        base = _init_env(tmp_path)
        scope = dict(SCOPE_VALID)
        scope["validity"]["status"] = "SCOPE_LOST"
        (base / "governance" / "scope.json").write_text(json.dumps(scope))
        mgr = RecoveryManager(base_dir=base, state_dir=base / "state_manager",
                              governance_dir=base / "governance",
                              planner_dir=base / "planner",
                              logs_dir=base / "logs",
                              recovery_dir=base / "recovery")
        result = mgr.boot()
        assert result.status == RecoveryStatus.SUCCESS
        current = json.loads((base / "state_manager" / "current_state.json").read_text())
        assert current.get("alerts", {}).get("scope_lost") is True
        assert current.get("workflow_stage", {}).get("program_fsm") == "SCOPE_LOST"

    def test_in_progress_tasks_blocked(self, tmp_path):
        base = _init_env(tmp_path)
        tq = {
            "schema_version": "1-structural",
            "revision": 0,
            "description": "test",
            "queue": {
                "structure": [
                    {
                        "identity": {"task_id": "task_1", "created_at": "now", "created_by_role": "Planner"},
                        "status": {"current": "IN_PROGRESS", "entered_at": "now"},
                        "priority": {"composite_priority": 0.5},
                        "source": {"source_pool": "test"},
                    }
                ],
                "description": "test",
            },
            "status_enum": {},
            "ordering": {"sorted_by_priority": ["task_1"]},
            "limits": {},
        }
        (base / "state_manager" / "task_queue.json").write_text(json.dumps(tq))
        mgr = RecoveryManager(base_dir=base, state_dir=base / "state_manager",
                              governance_dir=base / "governance",
                              planner_dir=base / "planner",
                              logs_dir=base / "logs",
                              recovery_dir=base / "recovery")
        result = mgr.boot()
        assert result.status == RecoveryStatus.SUCCESS
        tq_data = json.loads((base / "state_manager" / "task_queue.json").read_text())
        task = tq_data["queue"]["structure"][0]
        assert task["status"]["current"] == "BLOCKED"
        assert task["status"]["blocked_reason"] == "recovery_checkpoint_restore"

    def test_corrupted_revision_halt(self, tmp_path):
        base = _init_env(tmp_path)
        cs = json.loads((base / "state_manager" / "current_state.json").read_text())
        cs["revision"] = -1
        (base / "state_manager" / "current_state.json").write_text(json.dumps(cs))
        mgr = RecoveryManager(base_dir=base, state_dir=base / "state_manager",
                              governance_dir=base / "governance",
                              planner_dir=base / "planner",
                              logs_dir=base / "logs",
                              recovery_dir=base / "recovery")
        result = mgr.boot()
        assert result.status == RecoveryStatus.SUCCESS
        assert "step_5_check_revision" in result.steps_completed

    def test_audit_trail_malformed_halt(self, tmp_path):
        base = _init_env(tmp_path)
        (base / "logs" / "audit_log").write_text("bad line")
        mgr = RecoveryManager(base_dir=base, state_dir=base / "state_manager",
                              governance_dir=base / "governance",
                              planner_dir=base / "planner",
                              logs_dir=base / "logs",
                              recovery_dir=base / "recovery")
        result = mgr.boot()
        assert result.status == RecoveryStatus.SUCCESS
        assert "step_6_check_audit_trail" in result.steps_completed

    def test_planner_state_rebuilt_on_corruption(self, tmp_path):
        base = _init_env(tmp_path)
        (base / "planner" / "planner_state.json").write_text("not json")
        mgr = RecoveryManager(base_dir=base, state_dir=base / "state_manager",
                              governance_dir=base / "governance",
                              planner_dir=base / "planner",
                              logs_dir=base / "logs",
                              recovery_dir=base / "recovery")
        result = mgr.boot()
        assert result.status == RecoveryStatus.SUCCESS
        ps = json.loads((base / "planner" / "planner_state.json").read_text())
        assert ps["current_plan"] is None
        assert ps["waiting_reason"]["state"] == "recovery_rebuild"

    def test_resume_brief_contains_key_fields(self, tmp_path):
        base = _init_env(tmp_path)
        mgr = RecoveryManager(base_dir=base, state_dir=base / "state_manager",
                              governance_dir=base / "governance",
                              planner_dir=base / "planner",
                              logs_dir=base / "logs",
                              recovery_dir=base / "recovery")
        result = mgr.boot()
        brief = result.resume_brief
        assert brief is not None
        assert "boot_id" in brief
        assert "program_fsm" in brief
        assert "alerts" in brief
        assert "recovery_actions" in brief

    def test_resume_brief_written_to_disk(self, tmp_path):
        base = _init_env(tmp_path)
        mgr = RecoveryManager(base_dir=base, state_dir=base / "state_manager",
                              governance_dir=base / "governance",
                              planner_dir=base / "planner",
                              logs_dir=base / "logs",
                              recovery_dir=base / "recovery")
        result = mgr.boot()
        brief_file = base / "recovery" / "last_resume_brief.json"
        assert brief_file.exists()
        assert json.loads(brief_file.read_text()) == result.resume_brief

    def test_session_id_set_after_hand_control(self, tmp_path):
        base = _init_env(tmp_path)
        mgr = RecoveryManager(base_dir=base, state_dir=base / "state_manager",
                              governance_dir=base / "governance",
                              planner_dir=base / "planner",
                              logs_dir=base / "logs",
                              recovery_dir=base / "recovery")
        mgr.boot()
        current = json.loads((base / "state_manager" / "current_state.json").read_text())
        assert current["session_context"]["session_id"].startswith("boot_")
        assert current["pending_action"]["action_id"] == "recovery_resume"

    def test_no_checkpoint_first_boot(self, tmp_path):
        base = _init_env(tmp_path)
        mgr = RecoveryManager(base_dir=base, state_dir=base / "state_manager",
                              governance_dir=base / "governance",
                              planner_dir=base / "planner",
                              logs_dir=base / "logs",
                              recovery_dir=base / "recovery")
        result = mgr.boot()
        assert result.status == RecoveryStatus.SUCCESS

    def test_boot_impossible_no_scope_file(self, tmp_path):
        base = _init_env(tmp_path)
        (base / "governance" / "scope.json").unlink()
        mgr = RecoveryManager(base_dir=base, state_dir=base / "state_manager",
                              governance_dir=base / "governance",
                              planner_dir=base / "planner",
                              logs_dir=base / "logs",
                              recovery_dir=base / "recovery")
        result = mgr.boot()
        assert result.status == RecoveryStatus.BOOT_IMPOSSIBLE
