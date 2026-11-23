"""Offline regression tests for data-home path defaults.

No network calls, no writes outside ``BUGBOUNTAI_HOME``/pytest tmp_path.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from framework import paths
from framework.cli.main import create_parser
from framework.decision_engine.confidence import ConfidenceEngine
from framework.prompts.loader import PromptLoader
from framework.prompts.registry import PromptRegistry
from framework.recovery.manager import RecoveryManager

REPO_ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def isolated_home(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    home = tmp_path / "data_home"
    monkeypatch.setenv(paths.DATA_HOME_ENV, str(home))
    return home


def test_prompt_loader_default_dir_comes_from_paths(isolated_home: Path) -> None:
    loader = PromptLoader()
    assert loader._prompts_dir == paths.get_config_dir() / "prompts"
    assert str(isolated_home) in str(loader._prompts_dir)


def test_prompt_registry_default_loader_comes_from_paths(isolated_home: Path) -> None:
    PromptRegistry.reset_instance()
    try:
        registry = PromptRegistry()
        assert registry._loader._prompts_dir == paths.get_config_dir() / "prompts"
    finally:
        PromptRegistry.reset_instance()


def test_confidence_default_patterns_path_comes_from_paths(isolated_home: Path) -> None:
    engine = ConfidenceEngine()
    assert engine.patterns_path == str(paths.get_patterns_path())

    pattern_file = Path(engine.patterns_path)
    pattern_file.parent.mkdir(parents=True, exist_ok=True)
    pattern_file.write_text(json.dumps({"confirmed": ["sqli"], "fp": []}), encoding="utf-8")
    assert engine._load_patterns()["confirmed"] == ["sqli"]

    # Explicit overrides keep working (public API unchanged).
    custom = isolated_home / "custom.json"
    custom.write_text(json.dumps({"confirmed": [], "fp": ["noise"]}), encoding="utf-8")
    assert ConfidenceEngine(str(custom))._load_patterns()["fp"] == ["noise"]


def test_recovery_default_paths_come_from_paths(isolated_home: Path) -> None:
    mgr = RecoveryManager()
    assert mgr.scope_path == paths.get_scope_path()
    assert mgr.action_policy_path == paths.get_action_policy_path()
    assert mgr.planner_state_path == paths.get_planner_state_path()


def test_recovery_explicit_base_keeps_caller_layout(tmp_path: Path) -> None:
    base = tmp_path / "custom_campaign"
    mgr = RecoveryManager(base_dir=base)
    assert mgr.scope_path == base / "governance" / paths.get_scope_path().name
    assert mgr.action_policy_path == base / "governance" / paths.get_action_policy_path().name
    assert mgr.planner_state_path == base / "planner" / paths.get_planner_state_path().name


def test_cli_help_does_not_claim_autonomous_scanning() -> None:
    help_text = create_parser().format_help()
    assert "Autonomous Bug Bounty Runtime" not in help_text
    assert "not an autonomous scanner" in help_text.lower()
    assert "Human-guided" in help_text


def test_scripts_have_no_hardcoded_local_or_tmp_defaults() -> None:
    targets = sorted((REPO_ROOT / "scripts").glob("*.py"))
    targets += sorted((REPO_ROOT / "scripts").glob("*.sh"))
    targets += [
        REPO_ROOT / name
        for name in (
            "final_verification.py",
            "production_audit_runner.py",
            "runtime_param_val.py",
            "runtime_replay_verification.py",
            "validate_rc2_1.py",
            "verify_replay_fidelity.py",
        )
    ]
    forbidden = ("/home/bessilie", "/home/bess1lie", '"/tmp/', "'/tmp/")
    for script in targets:
        text = script.read_text(encoding="utf-8")
        for needle in forbidden:
            assert needle not in text, f"{script.name} still contains {needle!r}"
