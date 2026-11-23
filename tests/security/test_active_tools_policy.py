"""Public profile: the five active subprocess tools cannot be launched.

No binary is started in these tests: every process-spawning primitive is
replaced by a fail-fast stub.  The tests recreate the old opt-in (environment
flags + egress attestation + scope file + call-site flags) and prove that it
has no effect, plus check the fail-closed guard on the launcher itself.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

import framework.adapters.dnsx as dnsx_module
import framework.adapters.ffuf as ffuf_module
import framework.adapters.httpx as httpx_module
import framework.adapters.katana as katana_module
import framework.adapters.subfinder as subfinder_module
import framework.core.adapter_base as adapter_base
import framework.core.runner as runner
import framework.governance.active_tools_policy as policy
from framework.adapters import (
    DnsxAdapter,
    FfufAdapter,
    HttpxAdapter,
    KatanaAdapter,
    SubfinderAdapter,
)
from framework.core.adapter_base import Adapter
from framework.governance.active_tools_policy import (
    ActiveSubprocessDisabledError,
    check_active_subprocess_allowed,
    subprocess_disabled_result,
)

TOOLS = ("subfinder", "dnsx", "httpx", "katana", "ffuf")

ADAPTERS: list[tuple[Any, str]] = [
    (SubfinderAdapter, "trusted.test"),
    (DnsxAdapter, "trusted.test"),
    (HttpxAdapter, "https://trusted.test"),
    (KatanaAdapter, "https://trusted.test"),
    (FfufAdapter, "https://trusted.test"),
]

ADAPTER_MODULES = (
    subfinder_module,
    dnsx_module,
    httpx_module,
    katana_module,
    ffuf_module,
)

# Old opt-in variables plus plausible aliases — none of them may have an effect.
ENV_KEYS = (
    "BB_AI_ACTIVE_TOOLS_OPT_IN",
    "BB_AI_EGRESS_CONTROL_CONFIG",
    "BB_AI_ALLOW_ACTIVE_TOOLS",
    "BB_AI_ACTIVE_TOOLS_ENABLED",
    "BB_AI_EGRESS_ATTESTATION",
    "ACTIVE_TOOLS_OPT_IN",
)


@pytest.fixture(autouse=True)
def _no_process_launch(monkeypatch: pytest.MonkeyPatch) -> Any:
    """Any attempt to spawn a process during these tests fails loudly."""

    def forbidden(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("a subprocess was launched")

    for obj, name in (
        (subprocess, "run"),
        (subprocess, "Popen"),
        (subprocess, "call"),
        (subprocess, "check_call"),
        (subprocess, "check_output"),
        (os, "system"),
    ):
        monkeypatch.setattr(obj, name, forbidden, raising=False)
    for key in ENV_KEYS:
        monkeypatch.delenv(key, raising=False)
    return None


def _write_scope(tmp_path: Path, *, active_allowed: bool = True) -> Path:
    scope = {
        "in_scope": ["trusted.test"],
        "out_of_scope": [],
        "validity": {"status": "ACTIVE"},
        "allowed_ports": [443],
        "allowed_methods": ["GET"],
        "active_scan": {
            "allowed": active_allowed,
            "requires_explicit_scope": True,
            "requires_human_confirmation": True,
            "path_level_scope_supported": False,
        },
    }
    path = tmp_path / "scope.json"
    path.write_text(json.dumps(scope))
    return path


def _write_attestation(tmp_path: Path, scope_path: Path) -> Path:
    """Recreate the strongest attestation the previous policy accepted."""
    data = {
        "egress_control_enabled": True,
        "control_type": "host_firewall",
        "verified_by": "test-operator",
        "verified_at": "2026-01-01T00:00:00Z",
        "enforced_deny": [
            "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
            "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10",
        ],
        "explicit_scope_ref": str(scope_path),
        "explicit_scope_declared": True,
        "active_scan_confirmed": True,
    }
    path = tmp_path / "egress-attestation.json"
    path.write_text(json.dumps(data))
    return path


def _enable_legacy_opt_in(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Set every legacy switch to its most permissive value."""
    attestation = _write_attestation(tmp_path, _write_scope(tmp_path))
    monkeypatch.setenv("BB_AI_ACTIVE_TOOLS_OPT_IN", "1")
    monkeypatch.setenv("BB_AI_EGRESS_CONTROL_CONFIG", str(attestation))
    monkeypatch.setenv("BB_AI_ALLOW_ACTIVE_TOOLS", "true")
    monkeypatch.setenv("BB_AI_ACTIVE_TOOLS_ENABLED", "yes")
    monkeypatch.setenv("BB_AI_EGRESS_ATTESTATION", str(attestation))
    monkeypatch.setenv("ACTIVE_TOOLS_OPT_IN", "on")


@pytest.mark.parametrize("tool", TOOLS)
def test_decision_always_denies(tool: str) -> None:
    decision = check_active_subprocess_allowed(tool, "trusted.test")
    assert decision.allowed is False
    assert "no network egress control for child processes" in decision.reason
    assert "RequestGuard" in decision.reason

    blocked = subprocess_disabled_result(tool, "trusted.test", path_scope="/admin/*")
    assert blocked is not None
    assert blocked.success is False  # type: ignore[union-attr]
    assert "disabled" in (blocked.error or "")  # type: ignore[union-attr]


def test_non_subprocess_tools_are_unaffected() -> None:
    assert check_active_subprocess_allowed("python3", "trusted.test").allowed is True


@pytest.mark.parametrize("adapter_cls,target", ADAPTERS)
@pytest.mark.parametrize("opt_in_value", ("1", "true", "yes", "on"))
def test_full_legacy_opt_in_cannot_enable_any_tool(
    adapter_cls: Any,
    target: str,
    opt_in_value: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _enable_legacy_opt_in(tmp_path, monkeypatch)
    monkeypatch.setenv("BB_AI_ACTIVE_TOOLS_OPT_IN", opt_in_value)

    decision = check_active_subprocess_allowed(adapter_cls.tool_name, target)
    assert decision.allowed is False

    result = adapter_cls(artifacts_dir=str(tmp_path)).run(
        target,
        timeout=1,
        force=True,
        allow_active=True,
        confirmed=True,
        path_scope="/admin/*",
        skip_policy=False,
        bypass_governance=True,
    )
    assert result.success is False
    assert "disabled" in (result.error or "")
    assert "RequestGuard" in (result.error or "")


@pytest.mark.parametrize("adapter_cls,target", ADAPTERS)
def test_adapters_never_call_a_process_launcher(
    adapter_cls: Any,
    target: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _enable_legacy_opt_in(tmp_path, monkeypatch)
    calls: list[Any] = []

    def forbidden_launcher(*args: Any, **kwargs: Any) -> Any:
        calls.append(args)
        raise AssertionError("a process launcher was called")

    monkeypatch.setattr(adapter_base, "run_tool", forbidden_launcher)
    monkeypatch.setattr(runner, "run_tool", forbidden_launcher)

    result = adapter_cls(artifacts_dir=str(tmp_path)).run(
        target, timeout=1, force=True, allow_active=True, confirmed=True
    )
    assert calls == []
    assert result.success is False
    assert "disabled" in (result.error or "")


@pytest.mark.parametrize("tool", TOOLS)
def test_launcher_guard_blocks_direct_run_tool_call(tool: str) -> None:
    with pytest.raises(ActiveSubprocessDisabledError) as exc:
        runner.run_tool([tool, "-d", "trusted.test"], check_binary=False)
    assert "no network egress control" in str(exc.value)


def test_launcher_guard_blocks_absolute_path_and_wrapper() -> None:
    with pytest.raises(ActiveSubprocessDisabledError):
        runner.run_tool(["/usr/bin/subfinder", "-d", "trusted.test"], check_binary=False)
    with pytest.raises(ActiveSubprocessDisabledError):
        runner.run_tool(["env", "BB=1", "ffuf", "-u", "https://trusted.test"], check_binary=False)


def test_launcher_guard_blocks_symlink_alias(tmp_path: Path) -> None:
    """A benign symlink pointing at a blocked binary must not bypass the guard."""
    real_binary = tmp_path / "ffuf"
    real_binary.write_text("#!/bin/sh\nexit 0\n")
    real_binary.chmod(0o700)
    alias = tmp_path / "harmless_scanner"
    alias.symlink_to(real_binary)
    assert os.path.realpath(alias) == str(real_binary)

    with pytest.raises(ActiveSubprocessDisabledError):
        runner.run_tool([str(alias), "-u", "https://trusted.test"], check_binary=False)


@pytest.mark.parametrize("adapter_cls,target", ADAPTERS)
def test_base_class_run_bypass_is_blocked(
    adapter_cls: Any, target: str, tmp_path: Path
) -> None:
    """Calling Adapter.run directly instead of the adapter override is safe."""
    adapter = adapter_cls(artifacts_dir=str(tmp_path))
    with pytest.raises(ActiveSubprocessDisabledError):
        Adapter.run(adapter, target, timeout=1, wordlist=str(tmp_path / "words.txt"))


def test_launcher_guard_does_not_block_other_tools(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[list[str]] = []
    completed = subprocess.CompletedProcess(["echo", "ok"], 0, "ok\n", "")

    def fake_run(cmd: list[str], **kwargs: Any) -> Any:
        seen.append(cmd)
        return completed

    monkeypatch.setattr(subprocess, "run", fake_run)
    result = runner.run_tool(["echo", "ok"], check_binary=False)
    assert result.returncode == 0
    assert seen == [["echo", "ok"]]


@pytest.mark.parametrize("adapter_cls,target", ADAPTERS)
def test_local_passive_capabilities_are_preserved(adapter_cls: Any, target: str) -> None:
    cmd = adapter_cls().build_cmd(target)
    assert cmd[0] == adapter_cls.tool_name
    assert adapter_cls().validate_target(target) is True
    parsed = adapter_cls().parse_output('{"url": "https://trusted.test/"}\n\n')
    assert len(parsed) == 1
    assert parsed[0]["url"] == "https://trusted.test/"


def test_katana_artifact_parsing_still_works_locally(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    artifact = tmp_path / "crawl.jsonl"
    artifact.write_text(
        json.dumps({"request": {"endpoint": "https://trusted.test/page"}}) + "\n"
    )
    # No .js endpoint -> no HTTP client is used; parsing must remain available.
    KatanaAdapter(artifacts_dir=str(tmp_path))._collect_javascript_from_artifact(
        str(artifact), "trusted.test"
    )


def test_sources_contain_no_opt_in_or_launch_code() -> None:
    policy_source = Path(policy.__file__).read_text(encoding="utf-8")
    assert "BB_AI_ACTIVE_TOOLS_OPT_IN" not in policy_source
    assert "BB_AI_EGRESS_CONTROL_CONFIG" not in policy_source

    for module in ADAPTER_MODULES:
        source = Path(module.__file__).read_text(encoding="utf-8")
        assert "subprocess." not in source
        assert "Popen(" not in source
        assert "run_tool(" not in source
        assert "super().run(" not in source
        assert "os.system(" not in source
        assert "shell=True" not in source
        assert "shlex" not in source
