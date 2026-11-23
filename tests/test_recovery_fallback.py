import json
from framework.state_manager.manager import StateManager
from framework.recovery.manager import RecoveryManager, RecoveryStatus

def test_recovery_fallback_to_latest_valid(tmp_path):
    state_dir = tmp_path / "state_manager"
    audit_log = tmp_path / "logs" / "audit_log"
    state_dir.mkdir(parents=True)
    (tmp_path / "logs").mkdir(parents=True)
    
    sm = StateManager(state_dir=state_dir, audit_log=str(audit_log))
    
    # 1. Create a valid checkpoint
    sm.write("current_state.json", {"revision": 1, "schema_version": "1-structural", "alerts": {}}, "Planner", reason="init")
    sm.write("research_state.json", {"revision": 1, "schema_version": "1-structural", "assets": {}}, "Researcher", reason="init")
    sm.write("hypothesis_state.json", {"revision": 1, "schema_version": "1-structural", "hypotheses": {}}, "Analyst", reason="init")
    sm.write("task_queue.json", {"revision": 1, "schema_version": "1-structural", "queue": {"structure": []}}, "Planner", reason="init")
    
    cp1 = sm.create_checkpoint(trigger="valid_1")
    cp1_id = cp1["checkpoint_id"]
    
    # 2. Create a corrupt checkpoint
    cp_dir = state_dir / ".checkpoints"
    corrupt_id = "corrupt_id"
    (cp_dir / f"{corrupt_id}.json").write_text("{corrupt")
    
    # 3. Set the pointer to the corrupt one
    (cp_dir / "last_checkpoint_pointer").write_text(json.dumps({"checkpoint_id": corrupt_id}))
    
    # 4. Run recovery
    rm = RecoveryManager(state_dir=str(state_dir), logs_dir=str(tmp_path / "logs"))
    result = rm.boot()
    
    # 5. Verify
    assert result.status == RecoveryStatus.SUCCESS
    assert result.checkpoint_restored is True
    assert result.checkpoint_id == cp1_id
    
    # Check if pointer is updated
    pointer = json.loads((cp_dir / "last_checkpoint_pointer").read_text())
    assert pointer["checkpoint_id"] == cp1_id
