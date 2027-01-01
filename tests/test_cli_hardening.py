"""Offline regressions for CLI diagnostics and secret-safe logging.

No network calls, subprocesses or real credentials are used.  Every test runs
inside the per-test ``BUGBOUNTAI_HOME`` provided by ``tests/conftest.py``.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import stat
from pathlib import Path
from typing import Any

import pytest

from framework import paths
from framework.auth.models import SessionProfile
from framework.auth.providers import cdp as cdp_module
from framework.auth.providers.cdp import save_snapshot
from framework.cli.main import APP_VERSION, cmd_doctor, cmd_validate, create_parser, main
from framework.notifications.config import NotificationConfig
from framework.notifications.providers.telegram_provider import TelegramProvider
from framework.runtime.config import ConfigError, ConfigurationManager

TOKEN = "SECRET-DUMMY-TOKEN-1234567890"


def test_version_matches_candidate() -> None:
    assert APP_VERSION == "1.0.0"
    with pytest.raises(SystemExit) as exc:
        create_parser().parse_args(["--version"])
    assert exc.value.code == 0


@pytest.mark.parametrize("bad_state", [False, True])
def test_report_only_reads_local_sanitized_state(
    bad_state: bool, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from framework.cli import main as cli

    def forbidden(*args: Any, **kwargs: Any) -> None:
        pytest.fail("report initialized the runtime or read .env")

    monkeypatch.setattr(cli, "_load_components", forbidden)
    monkeypatch.setattr(cli, "load_dotenv", forbidden)
    from framework.state_manager.manager import StateManager

    manager = StateManager()
    state = manager.state_dir / "hypothesis_state.json"
    snapshot = json.dumps({
        "_hg_hypotheses": TOKEN if bad_state else {
            TOKEN: {
                "target": f"https://example.invalid/{TOKEN}",
                "vulnerability_type": f"<img src=x alt={TOKEN}>",
                "confidence": 0.89,
                "evidence": [{"headers": {"Authorization": TOKEN}}],
                "pattern_name": TOKEN,
                "remediation": TOKEN,
            },
            "bad-confidence": {"confidence": TOKEN},
        },
    })
    paths.ensure_parent(state).write_text(snapshot, encoding="utf-8")

    assert main(["report"]) == (1 if bad_state else 0)
    captured = capsys.readouterr()
    assert TOKEN not in captured.out + captured.err
    assert "<img" not in captured.out + captured.err
    if bad_state:
        assert captured.out == ""
        assert "Could not read or summarize" in captured.err
    else:
        assert captured.err == ""
        assert "Redacted summary" in captured.out
        assert "Confidence: 89%" in captured.out
        assert "Confidence: unrated" in captured.out
        assert "Total hypotheses: 2" in captured.out
    assert state.read_text(encoding="utf-8") == snapshot


def test_doctor_reports_module_health_on_clean_home(monkeypatch: pytest.MonkeyPatch) -> None:
    home = paths.get_data_home()
    for directory in (home, paths.get_logs_dir(), paths.get_workspace_dir()):
        paths.ensure_dir(directory)

    scope_path = home / "governance" / "scope.json"
    paths.ensure_dir(scope_path.parent)
    scope_path.write_text("{}", encoding="utf-8")

    validator = type("ScopeValidator", (), {"scope_path": scope_path})()

    class _Gov:
        def __init__(self) -> None:
            self.scope_validator = validator

        def check(self, *args: Any, **kwargs: Any) -> None:
            return None

    components: dict[str, Any] = {
        "sm": type("SM", (), {"read": lambda self, name: {}})(),
        "gov": _Gov(),
    }
    exit_code = cmd_doctor(argparse.Namespace(), components)
    assert exit_code == 0


def test_cli_creates_only_restrictive_paths(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["status"]) == 0
    capsys.readouterr()
    home = paths.get_data_home()
    assert stat.S_IMODE(home.stat().st_mode) == 0o700
    for path in home.rglob("*"):
        mode = stat.S_IMODE(path.stat().st_mode)
        expected = 0o700 if path.is_dir() else 0o600
        assert mode == expected, f"{path} has mode {mode:o}, expected {expected:o}"


def test_validate_requires_target(capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = cmd_validate(
        argparse.Namespace(target="  ", action="passive_recon"), {}
    )
    assert exit_code == 2
    payload = json.loads(capsys.readouterr().out)
    assert "--target" in payload["error"]


def test_session_snapshot_uses_restrictive_modes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cdp_module, "SNAPSHOT_DIR", tmp_path / "snapshots")
    profile = SessionProfile(
        profile_id="restricted",
        domain="lab.example",
        cookies={"session": "dummy"},
        tokens={"access_token": "dummy"},
    )
    snap_dir = asyncio.run(save_snapshot(profile))
    assert stat.S_IMODE(snap_dir.stat().st_mode) == 0o700
    for name in ("cookies.json", "tokens.json", "metadata.json"):
        assert stat.S_IMODE((snap_dir / name).stat().st_mode) == 0o600


def test_invalid_config_error_has_no_file_content(tmp_path: Path) -> None:
    config_path = tmp_path / "config.json"
    config_path.write_text('{"api_key": "SECRET-DUMMY-TOKEN", broken', encoding="utf-8")
    with pytest.raises(ConfigError) as exc:
        ConfigurationManager(config_file=str(config_path), env_file=None)
    message = str(exc.value)
    assert "Invalid JSON" in message and "line" in message
    assert "SECRET-DUMMY-TOKEN" not in message


def test_telegram_provider_never_logs_token_or_chat_id(
    caplog: pytest.LogCaptureFixture,
) -> None:
    config = NotificationConfig(
        enabled=True,
        telegram_bot_token=TOKEN,
        telegram_chat_id="123456789",
    )
    provider = TelegramProvider(config)

    class _Response:
        status_code = 200

        @staticmethod
        def json() -> dict[str, Any]:
            return {"ok": True, "result": {}}

    class _Client:
        async def post(self, url: str, json: dict[str, Any]) -> _Response:
            assert TOKEN in url  # the token is only in the request, never in logs
            return _Response()

    with caplog.at_level("INFO"):
        assert asyncio.run(provider._send_telegram_message(_Client(), "hello")) is True
    assert TOKEN not in caplog.text
    assert "123456789" not in caplog.text
    assert "configured" in caplog.text


def test_telegram_provider_does_not_log_raw_response(
    caplog: pytest.LogCaptureFixture,
) -> None:
    config = NotificationConfig(enabled=True, telegram_bot_token=TOKEN, telegram_chat_id="1")
    provider = TelegramProvider(config)

    class _Response:
        status_code = 500
        text = "SECRET-RESPONSE-BODY"

        @staticmethod
        def json() -> dict[str, Any]:
            raise ValueError("not json")

    class _Client:
        async def post(self, url: str, json: dict[str, Any]) -> _Response:
            return _Response()

    with caplog.at_level("INFO"):
        assert asyncio.run(provider._send_telegram_message(_Client(), "hello")) is False
    assert TOKEN not in caplog.text
    assert "SECRET-RESPONSE-BODY" not in caplog.text
