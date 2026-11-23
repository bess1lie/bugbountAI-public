"""Tests for the single user-data location helper and its write guarantees."""

from __future__ import annotations

import os
import stat
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from framework import paths


def test_default_data_home(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(paths.DATA_HOME_ENV, raising=False)
    assert paths.get_data_home() == Path.home() / ".local" / "share" / "bugbountai"


def test_env_override(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv(paths.DATA_HOME_ENV, str(tmp_path / "custom"))
    assert paths.get_data_home() == tmp_path / "custom"


def test_env_override_expands_user(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(paths.DATA_HOME_ENV, "~/bb-home-override")
    assert paths.get_data_home() == Path.home() / "bb-home-override"


def test_all_user_data_paths_live_under_data_home(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    home = tmp_path / "data"
    monkeypatch.setenv(paths.DATA_HOME_ENV, str(home))
    candidates = [
        paths.get_state_dir(),
        paths.get_logs_dir(),
        paths.get_knowledge_dir(),
        paths.get_reports_dir(),
        paths.get_graphs_dir(),
        paths.get_journals_dir(),
        paths.get_sessions_dir(),
        paths.get_artifacts_dir(),
        paths.get_governance_dir(),
        paths.get_scope_path(),
        paths.get_planner_state_path(),
        paths.get_audit_log_path(),
        paths.get_findings_report_path(),
        paths.get_parameter_intelligence_report_path(),
        paths.get_campaign_report_path(),
        paths.get_attack_graph_path(),
    ]
    for candidate in candidates:
        assert candidate == home / candidate.relative_to(home)
        assert candidate.is_absolute()


# ── Path traversal / containment ───────────────────────────────────────────

@pytest.mark.parametrize(
    "parts",
    [("..",), (".",), ("",), ("a/b",), ("/etc/passwd",), ("a", "..", "b")],
)
def test_get_data_path_rejects_unsafe_parts(parts: tuple[str, ...]) -> None:
    with pytest.raises(paths.PathSecurityError):
        paths.get_data_path(*parts)


def test_ensure_helpers_reject_path_outside_data_home(tmp_path: Path) -> None:
    home = paths.get_data_home()
    outside = tmp_path / "outside"
    outside.mkdir()
    for path in (home.parent / "escape", home / ".." / "escape", outside / "file"):
        with pytest.raises(paths.PathSecurityError):
            paths.ensure_dir(path)
        with pytest.raises(paths.PathSecurityError):
            paths.ensure_parent(path)
        with pytest.raises(paths.PathSecurityError):
            paths.write_sensitive_text(path, "x")


def test_getters_have_no_creation_side_effects(tmp_path: Path) -> None:
    monkeypatch = pytest.MonkeyPatch()
    home = tmp_path / "not-created"
    monkeypatch.setenv(paths.DATA_HOME_ENV, str(home))
    try:
        paths.get_scope_path()
        paths.get_findings_report_path()
        paths.get_audit_log_path()
        assert not home.exists()
    finally:
        monkeypatch.undo()


# ── Permissions / missing directories ──────────────────────────────────────

def test_ensure_dir_creates_nested_dirs_with_0700() -> None:
    target = paths.get_data_home() / "nested" / "deeper" / "leaf"
    result = paths.ensure_dir(target)
    assert result == target
    for directory in (target, target.parent, target.parent.parent):
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    # Idempotent.
    assert paths.ensure_dir(target) == target


def test_ensure_dir_fixes_loose_directory_mode() -> None:
    target = paths.get_data_home() / "loose"
    target.mkdir(parents=True, exist_ok=True)
    target.chmod(0o777)
    paths.ensure_dir(target)
    assert stat.S_IMODE(target.stat().st_mode) == 0o700


def test_ensure_parent_creates_parent_dirs_and_0600_file() -> None:
    target = paths.get_data_home() / "reports" / "2026" / "finding.json"
    result = paths.ensure_parent(target)
    assert result == target
    assert target.is_file()
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert stat.S_IMODE(target.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(target.parent.parent.stat().st_mode) == 0o700
    # Repeating must not truncate existing content.
    target.write_text("keep-me")
    paths.ensure_parent(target)
    assert target.read_text() == "keep-me"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_ensure_parent_fixes_loose_file_mode() -> None:
    target = paths.get_data_home() / "public.json"
    target.write_text("data")
    target.chmod(0o644)
    paths.ensure_parent(target)
    assert target.read_text() == "data"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


# ── Symlinks ───────────────────────────────────────────────────────────────

def test_symlinked_directory_is_rejected(tmp_path: Path) -> None:
    home = paths.get_data_home()
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "secret.txt"
    secret.write_text("do-not-touch")
    link = home / "logs"
    link.symlink_to(outside, target_is_directory=True)

    with pytest.raises(paths.PathSecurityError):
        paths.ensure_dir(link / "nested")
    with pytest.raises(paths.PathSecurityError):
        paths.ensure_parent(link / "audit.log")
    with pytest.raises(paths.PathSecurityError):
        paths.write_sensitive_text(link / "injected.log", "bad")
    assert secret.read_text() == "do-not-touch"
    assert not (outside / "injected.log").exists()


def test_symlinked_file_is_rejected(tmp_path: Path) -> None:
    home = paths.get_data_home()
    outside = tmp_path / "outside"
    outside.mkdir()
    secret = outside / "secret.txt"
    secret.write_text("unchanged")
    link = home / "scope.json"
    link.symlink_to(secret)

    with pytest.raises(paths.PathSecurityError):
        paths.ensure_parent(link)
    with pytest.raises(paths.PathSecurityError):
        paths.write_sensitive_text(link, "overwrite")
    assert secret.read_text() == "unchanged"
    assert link.is_symlink()


def test_symlinked_data_home_is_rejected(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    real = tmp_path / "real-home"
    real.mkdir()
    alias = tmp_path / "alias-home"
    alias.symlink_to(real, target_is_directory=True)
    monkeypatch.setenv(paths.DATA_HOME_ENV, str(alias))
    with pytest.raises(paths.PathSecurityError):
        paths.ensure_dir(paths.get_logs_dir())


# ── Atomic / concurrent writes and recovery ────────────────────────────────

def test_write_sensitive_text_is_atomic_and_secure() -> None:
    target = paths.get_reports_dir() / "atomic.json"
    paths.write_sensitive_text(target, '{"v": 1}')
    assert target.read_text() == '{"v": 1}'
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert list(target.parent.glob(paths.TEMP_PREFIX + "*")) == []

    paths.atomic_write_text(target, '{"v": 2}')
    assert target.read_text() == '{"v": 2}'
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


def test_failed_replace_keeps_previous_complete_file(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    target = paths.get_reports_dir() / "recover.json"
    paths.write_sensitive_text(target, "complete-old")

    def boom(*_args: object, **_kwargs: object) -> None:
        raise OSError("simulated interruption")

    original_replace = paths.os.replace
    monkeypatch.setattr(paths.os, "replace", boom)
    with pytest.raises(OSError):
        paths.write_sensitive_text(target, "partial-new")
    assert target.read_text() == "complete-old"
    assert list(target.parent.glob(paths.TEMP_PREFIX + "*")) == []

    # Restore only os.replace; monkeypatch.undo() would also drop the isolated
    # BUGBOUNTAI_HOME set by the autouse conftest fixture.
    monkeypatch.setattr(paths.os, "replace", original_replace)
    paths.write_sensitive_text(target, "complete-new")
    assert target.read_text() == "complete-new"


def test_cleanup_stale_temps_removes_only_old_temps() -> None:
    home = paths.get_data_home()
    target = paths.write_sensitive_text(home / "report.json", "final")
    directory = target.parent
    stale = directory / f"{paths.TEMP_PREFIX}stale"
    fresh = directory / f"{paths.TEMP_PREFIX}fresh"
    stale.write_text("half-written")
    fresh.write_text("in-progress")
    os.utime(stale, (1, 1))

    assert paths.cleanup_stale_temps(target) == 1
    assert not stale.exists()
    assert fresh.exists()
    assert target.read_text() == "final"


def test_concurrent_ensures_and_writes() -> None:
    root = paths.get_data_home() / "concurrent"

    def make_dir(index: int) -> Path:
        return paths.ensure_dir(root / f"d{index}" / "nested")

    with ThreadPoolExecutor(max_workers=8) as pool:
        dirs = list(pool.map(make_dir, range(16)))
    assert len(dirs) == 16
    assert all(stat.S_IMODE(p.stat().st_mode) == 0o700 for p in dirs)

    shared = root / "shared.json"
    payloads = [f'{{"writer": {i}, "padding": "{"x" * 128}"}}' for i in range(24)]

    def write(payload: str) -> None:
        paths.write_sensitive_text(shared, payload)

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(write, payloads))
    assert shared.read_text() in payloads
    assert stat.S_IMODE(shared.stat().st_mode) == 0o600
    assert stat.S_IMODE(shared.parent.stat().st_mode) == 0o700
