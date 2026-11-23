from __future__ import annotations

import tempfile
from pathlib import Path

from framework.auth.models import SessionProfile
from framework.auth.vault import SessionVault
from framework.auth.injector import SessionInjector


class TestSessionVault:
    def test_add_and_get(self):
        vault = SessionVault()
        profile = SessionProfile(profile_id="user_a", domain="example.com",
                                 cookies={"session": "abc123"})
        vault.add(profile)
        assert vault.get("user_a") is not None
        assert vault.get("user_a").domain == "example.com"
        assert vault.get("user_a").cookies == {"session": "abc123"}

    def test_list_profiles(self):
        vault = SessionVault()
        vault.add(SessionProfile(profile_id="a", domain="x.com"))
        vault.add(SessionProfile(profile_id="b", domain="y.com"))
        assert len(vault.list_profiles()) == 2

    def test_remove_profile(self):
        vault = SessionVault()
        vault.add(SessionProfile(profile_id="a", domain="x.com"))
        assert vault.remove("a") is True
        assert vault.get("a") is None
        assert vault.remove("nonexistent") is False

    def test_get_auth_headers(self):
        vault = SessionVault()
        profile = SessionProfile(
            profile_id="user_a",
            domain="example.com",
            cookies={"session": "abc", "csrf": "xyz"},
            tokens={"access_token": "tok123"},
            headers={"X-Custom": "val"},
        )
        vault.add(profile)
        headers = vault.get_auth_headers("example.com")
        assert "Cookie" in headers
        assert "session=abc" in headers["Cookie"] or "abc" in headers["Cookie"]
        assert headers["Authorization"] == "Bearer tok123"
        assert headers["X-Custom"] == "val"

    def test_switch_active_profile(self):
        vault = SessionVault()
        vault.add(SessionProfile(profile_id="a", domain="x.com"))
        vault.add(SessionProfile(profile_id="b", domain="y.com"))
        assert vault.get_active_profile().profile_id == "a"
        vault.set_active_profile("b")
        assert vault.get_active_profile().profile_id == "b"

    def test_persistence(self):
        with tempfile.TemporaryDirectory() as td:
            from framework.state_manager.manager import StateManager
            from framework.state_manager.models import Role
            sm = StateManager(state_dir=str(Path(td) / "sm"))
            # Ensure state directory exists with init
            sm.write("current_state.json", {"schema_version": "2-0-0", "revision": 1, "description": "test",
                "current_program": {}, "current_target": {}, "workflow_stage": {}, "active_surface": {},
                "current_task": {}, "current_hypothesis": {}, "planner_status": {}, "selected_action": {},
                "pending_action": {}, "fatigue": {}, "session_context": {}, "alerts": {}},
                Role.RECOVERY, reason="test", skip_invariants=True)

            vault1 = SessionVault(state_manager=sm)
            vault1.add(SessionProfile(profile_id="persist_test", domain="example.com", cookies={"s": "v"}))
            vault1._persist()

            vault2 = SessionVault(state_manager=sm)
            vault2.load_persisted()
            assert vault2.get("persist_test") is not None
            assert vault2.get("persist_test").cookies == {"s": "v"}


class TestSessionInjector:
    def test_inject_into_kwargs(self):
        vault = SessionVault()
        vault.add(SessionProfile(profile_id="u", domain="example.com",
                                 cookies={"s": "tok"}, tokens={"access_token": "at"}))
        injector = SessionInjector(vault)

        kwargs = {"artifacts": []}
        result = injector.inject_into_kwargs("https://example.com/api/test", kwargs)
        assert "headers" in result
        assert "Cookie" in result["headers"]

    def test_inject_no_vault(self):
        injector = SessionInjector()
        kwargs = {"artifacts": []}
        result = injector.inject_into_kwargs("https://example.com/api/test", kwargs)
        assert result == kwargs

    def test_inject_unknown_domain(self):
        vault = SessionVault()
        vault.add(SessionProfile(profile_id="u", domain="other.com", cookies={"s": "tok"}))
        injector = SessionInjector(vault)
        kwargs = {"artifacts": []}
        result = injector.inject_into_kwargs("https://different.com/api/test", kwargs)
        assert "headers" not in result


class TestDiffEngine:
    def test_simple_diff(self):
        from framework.auth.diff_engine import DiffEngine
        a = '{"user": {"name": "Alice", "balance": 100}}'
        b = '{"user": {"name": "Bob", "balance": 200}}'
        result = DiffEngine.compare(a, b)
        assert result.verdict == "IDOR_LIKELY"
        assert len(result.changed_fields) >= 2
        assert result.confidence > 0.3

    def test_ignore_timestamps(self):
        from framework.auth.diff_engine import DiffEngine
        a = '{"data": "same", "timestamp": "2024-01-01T00:00:00Z"}'
        b = '{"data": "same", "timestamp": "2025-06-15T12:00:00Z"}'
        result = DiffEngine.compare(a, b)
        assert result.verdict == "NO_DIFF"

    def test_detects_new_fields(self):
        from framework.auth.diff_engine import DiffEngine
        a = '{"name": "Alice"}'
        b = '{"name": "Alice", "email": "alice@example.com"}'
        result = DiffEngine.compare(a, b)
        assert len(result.new_fields) >= 1

    def test_auth_required(self):
        from framework.auth.diff_engine import DiffEngine
        a = '{}'
        b = '{}'
        result = DiffEngine.compare(a, b, status_a=200, status_b=401)
        assert result.verdict == "AUTH_REQUIRED"


class TestParameterExtractor:
    def test_extract_from_url(self):
        from framework.auth.parameter_extractor import ParameterExtractor
        e = ParameterExtractor()
        params = e.extract_from_url("https://example.com/api/orders?order_id=123&user_id=456")
        assert len(params) >= 2
        names = {p.name for p in params}
        assert "order_id" in names
        assert "user_id" in names

    def test_idor_candidate_detection(self):
        from framework.auth.parameter_extractor import ParameterExtractor
        e = ParameterExtractor()
        params = e.extract_from_url("https://example.com/api/orders?order_id=123")
        idor = [p for p in params if p.is_idor_candidate]
        assert len(idor) >= 1
        assert idor[0].name == "order_id"

    def test_classify_uuid(self):
        from framework.auth.parameter_extractor import ParameterExtractor
        assert ParameterExtractor._classify_type("550e8400-e29b-41d4-a716-446655440000") == "uuid"
        assert ParameterExtractor._classify_type("123") == "int"
        assert ParameterExtractor._classify_type("user@example.com") == "email"
