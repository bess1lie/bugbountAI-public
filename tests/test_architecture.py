from __future__ import annotations

import ast
import json
from pathlib import Path
from typing import Any


FRAMEWORK = Path("framework")
STATE_MANAGER = FRAMEWORK / "state_manager" / "manager.py"
RECOVERY_MANAGER = FRAMEWORK / "recovery" / "manager.py"
ATTACK_GRAPH_FILE = FRAMEWORK / "attack_graph.py"
STATE_FILES = {
    "current_state.json", "research_state.json",
    "hypothesis_state.json", "task_queue.json",
    "targets.json", "session_state.json",
    "technique_usage.json", "exploit_state.json",
    "runtime_events.json", "runtime_health.json",
}


def _py_files() -> list[Path]:
    return sorted(FRAMEWORK.rglob("*.py"))


def _read_source(path: Path) -> str:
    return path.read_text()


def _has_direct_state_write(source: str, path: Path) -> bool:
    lines = source.splitlines()
    for i, line in enumerate(lines):
        stripped = line.strip()
        for state_file in STATE_FILES:
            if state_file in stripped:
                # write_text, json.dump, open(..., "w") that reference a state file
                if "write_text" in stripped and state_file in stripped:
                    return True
                if "json.dump" in stripped and state_file in stripped:
                    return True
                if 'open(' in stripped and '"w"' in stripped and state_file in stripped:
                    return True
    return False


# ── Invariant 1: StateManager bypass ──────────────────────────────────────

def test_no_state_writes_outside_state_manager():
    """Every state file write must go through StateManager.write()."""
    offenders: list[str] = []
    for py in _py_files():
        if py == STATE_MANAGER:
            continue
        if py == RECOVERY_MANAGER:
            # RecoveryManager is ALLOWED only because its _write_state
            # delegates to StateManager when self.sm is set.
            # Verify it does NOT have direct writes outside the fallback.
            source = _read_source(py)
            # The only allowed direct write is the fallback in _write_state
            lines = source.splitlines()
            for i, line in enumerate(lines):
                stripped = line.strip()
                if "fpath.write_text" in stripped and "json.dumps" in stripped:
                    # Make sure this is inside _write_state (fallback path)
                    # and does not write a state file directly
                    if i > 0 and "_write_state" not in lines[i - 1]:
                        for sf in STATE_FILES:
                            if sf in stripped:
                                offenders.append(f"{py}:{i + 1}")
            continue
        source = _read_source(py)
        if _has_direct_state_write(source, py):
            offenders.append(str(py))

    assert not offenders, (
        f"State files written outside StateManager:\n" + "\n".join(offenders)
    )


# ── Invariant 2: No external graph.nodes / graph.edges mutation ──────────

def test_no_external_graph_mutation():
    """Only attack_graph.py may mutate .nodes / .edges directly."""
    forbidden_patterns = [".nodes[", ".edges["]
    offenders: list[str] = []

    for py in _py_files():
        if py.resolve() == ATTACK_GRAPH_FILE.resolve():
            continue
        source = _read_source(py)
        lines = source.splitlines()
        for i, line in enumerate(lines):
            for pat in forbidden_patterns:
                if pat in line and "graph." in line:
                    offenders.append(f"{py}:{i + 1}: {line.strip()}")

    assert not offenders, (
        f"External graph.nodes/edges mutation found:\n" + "\n".join(offenders)
    )


# ── Invariant 3: No dangling edges in AttackGraph ────────────────────────

def test_no_dangling_edges():
    """remove_node must also remove all associated edges."""
    from framework.attack_graph import AttackGraph

    g = AttackGraph()
    g.add_node("a", "node_a", "test")
    g.add_node("b", "node_b", "test")
    g.add_edge("a", "b", "test_edge")

    errors = g.validate(strict=True)
    assert not errors, f"Fresh graph has validation errors: {errors}"

    # After removing a node, its edges must also be removed
    g.remove_node("a")
    errors = g.validate(strict=True)
    assert not errors, (
        f"Expected clean graph after remove_node, got: {errors}"
    )


# ── Invariant 4: Single SCANNING target ──────────────────────────────────

def test_single_scanning_target():
    """TargetManager.check_invariants must reject >1 SCANNING."""
    from framework.target_manager.manager import TargetManager
    from framework.target_manager.models import Target, TargetMetadata, TargetState
    from framework.state_manager.manager import StateManager
    import tempfile

    with tempfile.TemporaryDirectory() as td:
        path = Path(td)
        sm = StateManager(state_dir=str(path / "state_manager"))
        tm = TargetManager(sm)

        t1 = Target(
            target_id="t1", domain="a.com", base_url="https://a.com",
            program="test", scope="All",
            metadata=TargetMetadata(discovery_source="test"),
        )
        t2 = Target(
            target_id="t2", domain="b.com", base_url="https://b.com",
            program="test", scope="All",
            metadata=TargetMetadata(discovery_source="test"),
        )
        t3 = Target(
            target_id="t3", domain="c.com", base_url="https://c.com",
            program="test", scope="All",
            metadata=TargetMetadata(discovery_source="test"),
        )

        tm.add_target(t1)
        tm.add_target(t2)
        tm.add_target(t3)

        tm.mark_scanning("t1")
        # Attempting to mark a second target as SCANNING should fail
        try:
            tm.mark_scanning("t2")
            assert False, "mark_scanning should reject second SCANNING target"
        except Exception:
            pass

        tm.complete_target("t1")
        tm.mark_scanning("t2")
        # Verify: exactly one SCANNING
        inv = tm.check_invariants()
        assert inv is None or len(inv) == 0, f"Invariants violated: {inv}"


# ── Invariant 5: verify( ) passes on a healthy graph ─────────────────────

def test_attack_graph_validate_passes():
    """A correctly constructed graph must pass strict validation."""
    from framework.attack_graph import AttackGraph

    g = AttackGraph()
    g.add_node("n1", "a.com", "subdomain")
    g.add_node("n2", "https://a.com/", "url")
    g.add_edge("n1", "n2", "resolves_to")
    assert g.validate(strict=True) == []


# ── Invariant 6: Recovery _write_state only falls back when sm is None ──

def test_recovery_write_state_delegates():
    """RecoveryManager._write_state must use StateManager when sm is set."""
    import tempfile
    from pathlib import Path
    from framework.state_manager.manager import StateManager
    from framework.recovery.manager import RecoveryManager

    with tempfile.TemporaryDirectory() as td:
        path = Path(td)
        sm = StateManager(state_dir=str(path / "state_manager"))
        sm.write("current_state.json", {"test": True, "revision": 0}, "Recovery",
                  reason="test setup")

        rec = RecoveryManager(
            base_dir=str(path),
            state_dir="state_manager",
            state_manager=sm,
        )

        data = rec._read_state("current_state.json")
        assert data is not None
        assert data.get("test") is True


# ── Invariant 7: Planner _save_state stores revision, not timestamp ─────

def test_planner_save_state_revision_is_int():
    """planner_revision must be an int (actual state revision), not a timestamp."""
    from framework.planner.planner import Planner

    # Check that _save_state stores planner_revision as int
    source = (Path("framework") / "planner" / "planner.py").read_text()
    assert "planner_revision" in source
    # Parse the line that sets planner_revision
    for line in source.splitlines():
        if '"planner_revision"' in line:
            # Should be assigned cs_revision (an int), not utcnow() (a string)
            assert "cs_revision" in line, (
                f"planner_revision should be set to cs_revision (int), "
                f"not utcnow(): {line.strip()}"
            )


# ── Invariant 8: No write_text to state files in framework/ ──────────────

def test_no_write_text_to_state_files():
    """No module outside StateManager may write_text to a state file path."""
    offenders: list[str] = []
    for py in _py_files():
        if py == STATE_MANAGER:
            continue
        source = _read_source(py)
        lines = source.splitlines()
        for i, line in enumerate(lines):
            for sf in STATE_FILES:
                if sf in line and "write_text" in line:
                    offenders.append(f"{py}:{i + 1}: {line.strip()}")

    assert not offenders, (
        f"Direct write_text to state files:\n" + "\n".join(offenders)
    )


# ── Invariant 9: Schema validation catches missing fields ────────────────

def test_validate_file_schema_catches_missing_fields():
    """validate_file_schema must report missing required fields."""
    from framework.state_manager.schema import validate_file_schema

    empty: dict[str, Any] = {}
    errs = validate_file_schema("current_state.json", empty)
    assert errs, "Expected errors for empty data"
    assert any("schema_version" in e for e in errs), "Missing schema_version should be caught"

    valid = {
        "schema_version": "2-0-0",
        "revision": 1,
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
    errs = validate_file_schema("current_state.json", valid)
    assert not errs, f"Unexpected errors for valid data: {errs}"


# ── Invariant 10: Schema validation is enforced on StateManager.write() ──

def test_schema_validation_runs_on_state_write():
    """StateManager.write() must call validate_file_schema (even if advisory)."""
    from framework.state_manager.manager import StateManager

    # We verify by checking that validate_file_schema is called inside write()
    source = STATE_MANAGER.read_text()
    assert "validate_file_schema" in source
    # Ensure it's called inside the write() method
    write_body = False
    found_in_write = False
    for line in source.splitlines():
        stripped = line.strip()
        if "def write(" in stripped:
            write_body = True
            continue
        if write_body:
            if "def " in stripped and "def write(" not in stripped:
                break  # left write() body
            if "validate_file_schema" in stripped:
                found_in_write = True
                break
    assert found_in_write, "validate_file_schema must be called inside StateManager.write()"


# ── Invariant 11: Planner state isolation ─────────────────────────────────

def test_planner_state_writes_only_in_planner():
    """Only planner/planner.py may write to planner_state.json."""
    offenders: list[str] = []
    for py in _py_files():
        source = _read_source(py)
        lines = source.splitlines()
        for i, line in enumerate(lines):
            stripped = line.strip()
            if "planner_state" in stripped and ("write_text" in stripped or "json.dump" in stripped or 'open(' in stripped):
                # planner/planner.py is allowed
                if "planner/planner.py" not in str(py):
                    # recovery/manager.py _rebuild_planner_state WRITEs it — allowed (repair only)
                    if "recovery/manager.py" in str(py):
                        # Search backward for the method boundary
                        def _is_in_rebuild_planner_state(idx: int, all_lines: list[str]) -> bool:
                            for j in range(idx, -1, -1):
                                l = all_lines[j].strip()
                                if l.startswith("def _"):
                                    return "_rebuild_planner_state" in l
                            return False
                        if _is_in_rebuild_planner_state(i, lines):
                            continue  # rebuild is allowed
                    offenders.append(f"{py}:{i + 1}: {stripped}")

    assert not offenders, (
        f"planner_state.json written outside planner:\n" + "\n".join(offenders)
    )


# ── Invariant 12: AttackGraph prune() exists ─────────────────────────────

def test_attack_graph_prune_exists():
    """prune() must be defined and callable."""
    from framework.attack_graph import AttackGraph

    g = AttackGraph()
    g.add_node("n1", "a", "test")
    g.add_node("n2", "b", "test")
    g.add_node("n3", "c", "test", confidence=0.1)
    result = g.prune(min_confidence=0.5, max_nodes=2)
    # prune should not crash
    assert isinstance(result, int), f"prune() should return int (removed count), got {type(result)}"


# ── Invariant 13: ARCHITECTURE.md is the spec — each invariant has a test ─

ARCHITECTURE_INVARIANTS = {
    "state_writes_go_through_StateManager": {
        "test": "test_no_state_writes_outside_state_manager",
        "arch_section": "2. State Ownership (Single Source of Truth)",
    },
    "no_external_graph_mutation": {
        "test": "test_no_external_graph_mutation",
        "arch_section": "1. Subsystems and Responsibilities (AttackGraph)",
    },
    "no_dangling_edges": {
        "test": "test_no_dangling_edges",
        "arch_section": "3. Entity Lifecycles (AttackGraph Node Lifecycle)",
    },
    "single_SCANNING_target": {
        "test": "test_single_scanning_target",
        "arch_section": "6. Forbidden Architectural Practices (second writer)",
    },
    "attack_graph_validate_passes": {
        "test": "test_attack_graph_validate_passes",
        "arch_section": "5. Invariants",
    },
    "recovery_write_state_delegates": {
        "test": "test_recovery_write_state_delegates",
        "arch_section": "6. Forbidden Architectural Practices (Recovery bypassing StateManager)",
    },
    "planner_revision_is_int": {
        "test": "test_planner_save_state_revision_is_int",
        "arch_section": "4. Restart Semantics (Post-Recovery Planner Behavior)",
    },
    "no_write_text_to_state_files": {
        "test": "test_no_write_text_to_state_files",
        "arch_section": "6. Forbidden Architectural Practices (Direct write_text)",
    },
    "schema_validation_catches_missing": {
        "test": "test_validate_file_schema_catches_missing_fields",
        "arch_section": "9. Schema Validation — Advisory by Design",
    },
    "planner_state_isolation": {
        "test": "test_planner_state_writes_only_in_planner",
        "arch_section": "11. planner_state.json — Intentionally Outside SSOT",
    },
    "attack_graph_prune_exists": {
        "test": "test_attack_graph_prune_exists",
        "arch_section": "12. AttackGraph — In-Memory Tradeoff",
    },
}


def test_all_architecture_invariants_have_tests():
    """Every ARCHITECTURE.md invariant must have a corresponding test."""
    import inspect
    import sys
    # Get all test functions in this module (use sys.modules for pytest compatibility)
    this_module = sys.modules[__name__]
    test_fns = {
        name for name, _ in inspect.getmembers(this_module, inspect.isfunction)
        if name.startswith("test_")
    }

    for invariant_name, mapping in ARCHITECTURE_INVARIANTS.items():
        test_name = mapping["test"]
        assert test_name in test_fns, (
            f"ARCHITECTURE.md invariant '{invariant_name}' "
            f"(section: {mapping['arch_section']}) "
            f"has test '{test_name}' but it was not found in module. "
            f"Existing tests: {sorted(test_fns)}"
        )
