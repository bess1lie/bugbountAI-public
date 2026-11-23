from __future__ import annotations

import json
from pathlib import Path

import pytest

from framework.governance import (
    Governance,
    ScopeValidator,
    ActionPolicyValidator,
    ApprovalTracker,
)


SCOPE_VALID = {
    "program": {"id": "test", "name": "Test", "platform": "hackerone"},
    "validity": {"starts": None, "ends": None, "version": "1", "status": "ACTIVE"},
    "in_scope": ["*.example.com", "test.example.com"],
    "out_of_scope": ["evil.example.com"],
    "forbidden_techniques": ["dos"],
    "allowed_poc_types": [],
    "rate_limits": {"default_rps": 5, "per_host": {}},
    "auth_policy": {"account_required": False, "login_flow_allowed": False, "lockout_threshold": None},
    "third_party_exclusions": [],
    "live_data_policy": {"writes_allowed": False, "destructive_allowed": False},
    "human_confirmation_required_for": ["injection", "ssrf"],
}

SCOPE_LOST = {**SCOPE_VALID, "validity": {"starts": None, "ends": None, "version": "1", "status": "SCOPE_LOST"}}

POLICY_DENY = {
    "version": "1",
    "scope_authority": "governance/scope.json",
    "default": "deny",
    "categories": {
        "autonomous_always": ["passive_recon", "dns_resolve"],
        "never_even_with_approval": ["dos"],
        "requires_human_confirmation": ["active_poc_injection"],
    },
    "rules": [],
}


@pytest.fixture
def tmp_scope(tmp_path: Path) -> Path:
    p = tmp_path / "scope.json"
    p.write_text(json.dumps(SCOPE_VALID))
    return p


@pytest.fixture
def tmp_policy(tmp_path: Path) -> Path:
    p = tmp_path / "action_policy.json"
    p.write_text(json.dumps(POLICY_DENY))
    return p


@pytest.fixture
def tmp_pending(tmp_path: Path) -> Path:
    p = tmp_path / "pending_approval.md"
    p.write_text("")
    return p


class TestScopeValidator:
    def test_valid_target(self, tmp_scope: Path):
        sv = ScopeValidator(str(tmp_scope))
        r = sv.validate_target("sub.example.com")
        assert r.is_valid
        assert r.in_scope

    def test_out_of_scope(self, tmp_scope: Path):
        sv = ScopeValidator(str(tmp_scope))
        r = sv.validate_target("evil.com")
        assert not r.is_valid
        assert r.out_of_scope

    def test_scope_lost(self, tmp_path: Path):
        p = tmp_path / "scope_lost.json"
        p.write_text(json.dumps(SCOPE_LOST))
        sv = ScopeValidator(str(p))
        r = sv.validate_target("sub.example.com")
        assert not r.is_valid
        assert r.scope_lost

    def test_forbidden_technique(self, tmp_scope: Path):
        sv = ScopeValidator(str(tmp_scope))
        r = sv.validate_technique("dos")
        assert r.technique_forbidden

    def test_allowed_technique(self, tmp_scope: Path):
        sv = ScopeValidator(str(tmp_scope))
        r = sv.validate_technique("xss")
        assert not r.technique_forbidden

    def test_missing_file(self, tmp_path: Path):
        sv = ScopeValidator(str(tmp_path / "nonexistent.json"))
        r = sv.validate_target("test.com")
        assert not r.is_valid
        assert r.errors


class TestActionPolicyValidator:
    def test_allow_passive_recon(self, tmp_policy: Path):
        pv = ActionPolicyValidator(str(tmp_policy))
        r = pv.classify("passive_recon")
        assert r.decision.value == "allow"

    def test_deny_dos(self, tmp_policy: Path):
        pv = ActionPolicyValidator(str(tmp_policy))
        r = pv.classify("dos")
        assert r.decision.value == "deny"

    def test_requires_human(self, tmp_policy: Path):
        pv = ActionPolicyValidator(str(tmp_policy))
        r = pv.classify("active_poc_injection")
        assert r.decision.value == "requires_human"

    def test_unknown_action_default_requires_human(self, tmp_policy: Path):
        pv = ActionPolicyValidator(str(tmp_policy))
        r = pv.classify("unknown_action")
        assert r.decision.value == "requires_human"

    def test_missing_file(self, tmp_path: Path):
        pv = ActionPolicyValidator(str(tmp_path / "nonexistent.json"))
        r = pv.classify("passive_recon")
        assert r.errors


class TestApprovalTracker:
    def test_request_and_check(self, tmp_pending: Path):
        at = ApprovalTracker(str(tmp_pending))
        req = at.request_approval("active_poc_injection", "sub.example.com", "test")
        assert req.status == "pending"
        status = at.check_status("active_poc_injection", "sub.example.com")
        assert status is not None

    def test_not_approved_by_default(self, tmp_pending: Path):
        at = ApprovalTracker(str(tmp_pending))
        assert not at.is_approved("active_poc_injection", "sub.example.com")

    def test_clear_approved(self, tmp_pending: Path):
        at = ApprovalTracker(str(tmp_pending))
        at.request_approval("test_action", "target.com", "test")
        at.clear_approved("test_action", "target.com")
        assert not at.is_approved("test_action", "target.com")


class TestGovernance:
    def test_allow_passive_recon(self, tmp_scope: Path, tmp_policy: Path, tmp_pending: Path):
        g = Governance(str(tmp_scope), str(tmp_policy), str(tmp_pending))
        r = g.check("sub.example.com", "passive_recon")
        assert r.allowed
        assert not r.requires_human
        assert not r.errors

    def test_deny_dos(self, tmp_scope: Path, tmp_policy: Path, tmp_pending: Path):
        g = Governance(str(tmp_scope), str(tmp_policy), str(tmp_pending))
        r = g.check("sub.example.com", "dos")
        assert not r.allowed
        assert not r.requires_human

    def test_requires_human_then_not_approved(self, tmp_scope: Path, tmp_policy: Path, tmp_pending: Path):
        g = Governance(str(tmp_scope), str(tmp_policy), str(tmp_pending))
        r = g.check("sub.example.com", "active_poc_injection")
        assert not r.allowed
        assert r.requires_human

    def test_scope_lost_denies_everything(self, tmp_path: Path):
        scope_file = tmp_path / "scope_lost.json"
        scope_file.write_text(json.dumps(SCOPE_LOST))
        policy_file = tmp_path / "policy.json"
        policy_file.write_text(json.dumps(POLICY_DENY))
        pending_file = tmp_path / "pending.md"
        pending_file.write_text("")
        g = Governance(str(scope_file), str(policy_file), str(pending_file))
        r = g.check("sub.example.com", "passive_recon")
        assert not r.allowed

    def test_out_of_scope_denies(self, tmp_scope: Path, tmp_policy: Path, tmp_pending: Path):
        g = Governance(str(tmp_scope), str(tmp_policy), str(tmp_pending))
        r = g.check("evil.com", "passive_recon")
        assert not r.allowed

    def test_check_and_raise_raises_on_deny(self, tmp_scope: Path, tmp_policy: Path, tmp_pending: Path):
        g = Governance(str(tmp_scope), str(tmp_policy), str(tmp_pending))
        with pytest.raises(PermissionError):
            g.check_and_raise("evil.com", "passive_recon")

    def test_check_and_raise_passes(self, tmp_scope: Path, tmp_policy: Path, tmp_pending: Path):
        g = Governance(str(tmp_scope), str(tmp_policy), str(tmp_pending))
        g.check_and_raise("sub.example.com", "passive_recon")
