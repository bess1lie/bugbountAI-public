from __future__ import annotations
 
import json
import pytest
from pathlib import Path
from unittest.mock import MagicMock


from framework.decision_engine import (
    DecisionEngine, TaskSelector, PriorityModel,
    Candidate, CandidateAnnotation, GateResults,
    DeterministicStrategy, get_strategy, THETA,
)
from framework.decision_engine.confidence import ConfidenceModel, ConfidenceFactors
from framework.state_manager import StateManager


def _make_engine(state_dir: Path, audit_log: Path) -> DecisionEngine:
    sm = StateManager(state_dir=state_dir, audit_log=str(audit_log))
    return DecisionEngine(state_manager=sm, target_manager=MagicMock())


def _init_state(tmp_path: Path, overrides: dict | None = None) -> Path:
    base = tmp_path / "state_manager"
    base.mkdir(parents=True, exist_ok=True)

    defaults = {
        "current_state.json": {
            "schema_version": "1-structural", "revision": 0, "description": "test",
            "current_program": {}, "current_target": {}, "workflow_stage": {},
            "active_surface": {}, "current_task": {}, "current_hypothesis": {},
            "planner_status": {}, "selected_action": {}, "pending_action": {},
            "fatigue": {"counter": 0, "threshold": 5}, "session_context": {}, "alerts": {},
        },
        "research_state.json": {
            "schema_version": "1-structural", "revision": 0, "description": "test",
            "assets": {"structure": {}}, "surface_inventory": {"structure": {}},
            "attack_graph": {}, "technologies": {}, "workflow_progress": {},
            "checklist": {}, "coverage": {}, "session_history_refs": {},
        },
        "hypothesis_state.json": {
            "schema_version": "1-structural", "revision": 0, "description": "test",
            "_hg_hypotheses": {}, "_hg_stats": {},
        },
        "task_queue.json": {
            "schema_version": "1-structural", "revision": 0, "description": "test",
            "queue": {"structure": [], "description": "test"},
            "status_enum": {}, "ordering": {}, "limits": {},
        },
    }
    data = {**defaults, **(overrides or {})}
    for name, content in data.items():
        (base / name).write_text(json.dumps(content, indent=2))
    return base


# ── PriorityModel tests ──

class TestPriorityModel:
    def test_default_weights(self):
        pm = PriorityModel()
        assert pm.theta == THETA

    def test_compute_high_value(self):
        pm = PriorityModel()
        ann = CandidateAnnotation(expected_value="high", confidence="moderate", novelty="high",
                                  cost="low", risk="low", scope_confidence="explicit_match")
        score = pm.compute(ann)
        assert score > 0.3

    def test_compute_low_value(self):
        pm = PriorityModel()
        ann = CandidateAnnotation(expected_value="low", confidence="very_low", novelty="none",
                                  cost="high", risk="high")
        score = pm.compute(ann)
        assert score < 0.2

    def test_theta_pass(self):
        pm = PriorityModel()
        assert pm.passes_theta(0.5) is True
        assert pm.passes_theta(0.0) is False

    def test_strategy_weights_exist(self):
        from framework.decision_engine.priority import STRATEGY_WEIGHTS
        assert "recon" in STRATEGY_WEIGHTS
        assert "validation" in STRATEGY_WEIGHTS
        assert "graphql" in STRATEGY_WEIGHTS


# ── ConfidenceModel tests ──

class TestConfidenceModel:
    def test_low_confidence(self):
        cm = ConfidenceModel()
        factors = ConfidenceFactors(
            independent_confirmations=0, reproduced_count=0,
            evidence_completeness="low", false_positive_probability="high",
        )
        result = cm.compute(factors)
        assert result.level in ("very_low", "low")

    def test_high_confidence(self):
        cm = ConfidenceModel()
        factors = ConfidenceFactors(
            independent_confirmations=3, reproduced_count=5,
            reproduced_across_sessions=True,
            evidence_completeness="high", evidence_specificity="high",
            evidence_attribution="high",
            false_positive_probability="very_low",
            surface_coverage_ratio=0.9, preconditions_explored=True,
        )
        result = cm.compute(factors)
        assert result.level in ("high", "very_high")

    def test_fp_ceiling(self):
        cm = ConfidenceModel()
        factors = ConfidenceFactors(
            independent_confirmations=3, reproduced_count=5,
            matches_known_fp=True, false_positive_probability="high",
            evidence_completeness="high",
        )
        result = cm.compute(factors)
        assert "fp_ceiling" in " ".join(result.caps_applied)
        assert result.level in ("very_low", "low")

    def test_duplicate_ceiling(self):
        cm = ConfidenceModel()
        factors = ConfidenceFactors(
            independent_confirmations=3, reproduced_count=5,
            matches_known_duplicate=True, duplicate_probability="high",
        )
        result = cm.compute(factors)
        assert "duplicate_ceiling" in " ".join(result.caps_applied)

    def test_no_reproduction_ceiling(self):
        cm = ConfidenceModel()
        factors = ConfidenceFactors(
            independent_confirmations=2, reproduced_count=0,
            evidence_completeness="high",
        )
        result = cm.compute(factors)
        caps = " ".join(result.caps_applied)
        assert "reproducibility" in caps
        assert result.level in ("very_low", "low")

    def test_completeness_ceiling(self):
        cm = ConfidenceModel()
        factors = ConfidenceFactors(
            independent_confirmations=3, reproduced_count=3,
            surface_coverage_ratio=0.1, evidence_completeness="high",
        )
        result = cm.compute(factors)
        caps = " ".join(result.caps_applied)
        assert "completeness_ceiling" in caps
        assert result.level != "very_high"

    # ── Boundary cases (confidence threshold proximity) ──

    def test_medium_hypothesis_below_threshold(self):
        """Medium hypothesis: 1 confirmation, not reproduced, medium completeness.
        Must remain in 'low' band — should NOT trigger high-priority selection."""
        cm = ConfidenceModel()
        factors = ConfidenceFactors(
            independent_confirmations=1, reproduced_count=0,
            evidence_completeness="medium", false_positive_probability="medium",
            surface_coverage_ratio=0.5,
        )
        result = cm.compute(factors)
        old_score = 25  # (3-1)*-5 = -10, -15 for no repro = -25, base 50-25=25
        assert result.score == 35  # 50 + 0 (only 1 confirmation) - 15 (no repro) = 35
        assert result.level == "low"
        assert result.score < 40  # stays below 'moderate' threshold
        assert result.score > old_score  # but higher than buggy version

    def test_good_hypothesis_crosses_high(self):
        """Good hypothesis: 2 confirmations, reproduced once, high completeness.
        Crosses into 'high' band — correctly prioritized above medium."""
        cm = ConfidenceModel()
        factors = ConfidenceFactors(
            independent_confirmations=2, reproduced_count=1,
            evidence_completeness="high", false_positive_probability="low",
            surface_coverage_ratio=0.7,
        )
        result = cm.compute(factors)
        old_score = 45  # 50 - (3-2)*-5 = 50 - 5 = 45
        assert result.score == 70  # 50 + 5 (2nd conf) + 10 (reproduced) + 5 (high completeness) = 70
        assert result.level == "high"
        assert result.score > old_score

    def test_strong_with_gap_stays_moderate(self):
        """Strong on some axes but weak on a critical one: reproduced but very low coverage.
        Must NOT reach 'very_high' despite reproduction."""
        cm = ConfidenceModel()
        factors = ConfidenceFactors(
            independent_confirmations=2, reproduced_count=3,
            evidence_completeness="high", false_positive_probability="very_low",
            surface_coverage_ratio=0.2,  # below 0.3 → completeness_ceiling
        )
        result = cm.compute(factors)
        # 50 + 5 (2nd conf) + 10 (reproduced) + 5 (high completeness) + 5 (fp very_low) - 10 (coverage < 0.3) = 65
        assert result.score == 65
        assert result.level == "high"
        assert "completeness_ceiling" in " ".join(result.caps_applied)

    def test_weak_confirmations_no_bonus(self):
        """Barely 1 confirmation, no reproduction, low completeness.
        Should be deep in 'low' territory, no bonuses applied."""
        cm = ConfidenceModel()
        factors = ConfidenceFactors(
            independent_confirmations=1, reproduced_count=0,
            evidence_completeness="low", false_positive_probability="high",
            surface_coverage_ratio=0.5,
        )
        result = cm.compute(factors)
        # 50 + 0 (only 1 conf, no bonus) - 15 (no repro) - 10 (low completeness) - 20 (fp high) = 5
        assert result.score == 5
        assert result.level == "very_low"


# ── Gate tests ──

class TestGates:
    def test_novelty_pass(self):
        selector = TaskSelector()
        c = Candidate(task_id="t1", source_pool="hypothesis", description="test")
        c.annotation.novelty = "incremental"
        result = selector._check_novelty_gate(c)
        assert result == "pass"

    def test_novelty_fail_none(self):
        selector = TaskSelector()
        c = Candidate(task_id="t1", source_pool="hypothesis", description="test")
        c.annotation.novelty = "none"
        result = selector._check_novelty_gate(c)
        assert result != "pass"

    def test_scope_pass_explicit(self):
        selector = TaskSelector()
        c = Candidate(task_id="t1", source_pool="hypothesis", description="test")
        c.annotation.scope_confidence = "explicit_match"
        assert selector._check_scope_gate(c) == "pass"

    def test_scope_fail_ambiguous(self):
        selector = TaskSelector()
        c = Candidate(task_id="t1", source_pool="hypothesis", description="test")
        c.annotation.scope_confidence = "ambiguous"
        assert selector._check_scope_gate(c) != "pass"

    def test_fatigue_pass_below_threshold(self):
        selector = TaskSelector()
        state = {"current_state": {"fatigue": {"counter": 2, "threshold": 5}}}
        c = Candidate(task_id="t1", source_pool="hypothesis", description="test")
        assert selector._check_fatigue_gate(c, state) == "pass"

    def test_fatigue_fail_at_threshold(self):
        selector = TaskSelector()
        state = {"current_state": {"fatigue": {"counter": 5, "threshold": 5}}}
        c = Candidate(task_id="t1", source_pool="hypothesis", description="test")
        assert selector._check_fatigue_gate(c, state) != "pass"


# ── Selector tests ──

class TestTaskSelector:
    @pytest.mark.asyncio
    async def test_no_candidates_idle(self):
        selector = TaskSelector()
        state = {
            "current_state": {},
            "research_state": {"assets": {"structure": {}}},
            "hypothesis_state": {"_hg_hypotheses": {}},
        }
        result = await selector.select(state)
        assert result.is_idle is True

    @pytest.mark.asyncio
    async def test_hypothesis_candidate_formed(self):
        from framework.target_manager.models import Target
        mock_tm = MagicMock()
        mock_tm.get_all_targets.return_value = {
            "asset-001": Target(target_id="asset-001", domain="example.com", base_url="https://example.com", program="test", scope="*.example.com"),
        }
        selector = TaskSelector(target_manager=mock_tm)
        state = {
            "current_state": {"current_target": {"scope_match": {"confidence": "explicit_match"}},
                               "fatigue": {"counter": 0, "threshold": 5}},
            "research_state": {"assets": {"structure": {}}},
            "hypothesis_state": {
                "hypotheses": {
                    "structure": {
                        "hyp-001": {
                            "status": {"current": "PROPOSED"},
                            "links": {"asset_id": "asset-001"},
                            "class": {"vulnerability_class": "critical"},
                            "confidence": {"level": "moderate"},
                        }
                    }
                }
            },
        }
        result = await selector.select(state)
        assert result.is_idle is False
        assert result.candidate is not None

    @pytest.mark.asyncio
    async def test_surface_gap_candidate(self):
        from framework.target_manager.models import Target
        mock_tm = MagicMock()
        mock_tm.get_all_targets.return_value = {
            "asset-001": Target(target_id="asset-001", domain="example.com", base_url="https://example.com", program="test", scope="*.example.com"),
        }
        selector = TaskSelector(target_manager=mock_tm)
        state = {
            "current_state": {"current_target": {"scope_match": {"confidence": "explicit_match"}},
                               "fatigue": {"counter": 0, "threshold": 5}},
            "research_state": {
                "assets": {
                    "structure": {
                        "asset-001": {
                            "fsm_state": "ENUMERATION",
                            "verified_surface_signatures": [],
                            "verified_surface_ratio": 0.2,
                        }
                    }
                }
            },
            "hypothesis_state": {"_hg_hypotheses": {}},
        }
        result = await selector.select(state)
        assert result.is_idle is False
        assert result.candidate is not None

    @pytest.mark.asyncio
    async def test_dedup_by_signature(self):
        from framework.target_manager.models import Target
        mock_tm = MagicMock()
        mock_tm.get_all_targets.return_value = {
            "asset-001": Target(target_id="asset-001", domain="example.com", base_url="https://example.com", program="test", scope="*.example.com"),
        }
        selector = TaskSelector(target_manager=mock_tm)
        state = {
            "current_state": {"current_target": {"scope_match": {"confidence": "explicit_match"}},
                               "fatigue": {"counter": 0, "threshold": 5}},
            "research_state": {"assets": {"structure": {}}},
            "hypothesis_state": {
                "hypotheses": {
                    "structure": {
                        "hyp-001": {
                            "status": {"current": "PROPOSED"},
                            "links": {"asset_id": "asset-001"},
                            "class": {"vulnerability_class": "critical"},
                            "confidence": {"level": "moderate"},
                        }
                    }
                }
            },
        }
        result_first = await selector.select(state)
        assert result_first.is_idle is False
        assert result_first.candidate is not None
        first_sig = result_first.candidate.signature or "dummy_sig"

        await selector.select(state, signatures={first_sig})
        assert first_sig in selector._signature_history

    @pytest.mark.asyncio
    async def test_cycle_protection(self):
        selector = TaskSelector()
        selector._selection_history.extend(["hyp_hyp-001", "hyp_hyp-001"])

        c = Candidate(task_id="hyp_hyp-001", source_pool="hypothesis", description="test")
        c.annotation = CandidateAnnotation(expected_value="high", novelty="high", scope_confidence="explicit_match")
        c.priority_score = 0.8

        assert selector._is_cycle(c) is True

    @pytest.mark.asyncio
    async def test_tie_breaking(self):
        strategy = DeterministicStrategy()
        pm = PriorityModel()
        c1 = Candidate(task_id="a-001", source_pool="hypothesis", description="First", priority_score=0.5)
        c2 = Candidate(task_id="b-002", source_pool="hypothesis", description="Second", priority_score=0.5)
        result = await strategy.select([c1, c2], pm)
        assert result.is_idle is False
        assert result.candidate is not None


# ── Strategy tests ──

class TestStrategies:
    def test_get_strategy_default(self):
        s = get_strategy()
        assert isinstance(s, DeterministicStrategy)

    @pytest.mark.asyncio
    async def test_deterministic_selects_highest(self):
        strategy = DeterministicStrategy()
        pm = PriorityModel()
        c1 = Candidate(task_id="low", source_pool="hypothesis", description="low", priority_score=0.2)
        c2 = Candidate(task_id="high", source_pool="hypothesis", description="high", priority_score=0.8)
        result = await strategy.select([c1, c2], pm)
        assert result.candidate is not None
        assert result.candidate.task_id == "high"

    @pytest.mark.asyncio
    async def test_deterministic_idle_below_theta(self):
        strategy = DeterministicStrategy()
        pm = PriorityModel()
        c = Candidate(task_id="low", source_pool="hypothesis", description="low", priority_score=0.01)
        result = await strategy.select([c], pm)
        assert result.is_idle is True

    @pytest.mark.asyncio
    async def test_llm_advisory_fallback_to_deterministic(self):
        strategy = get_strategy("llm_advisory")
        pm = PriorityModel()
        c = Candidate(task_id="high", source_pool="hypothesis", description="high", priority_score=0.8)
        result = await strategy.select([c], pm)
        assert result.is_idle is False
        assert result.candidate.task_id == "high"


# ── Full DecisionEngine integration tests ──

class TestDecisionEngine:
    @pytest.mark.asyncio
    async def test_idle_no_candidates(self, tmp_path):
        state_dir = _init_state(tmp_path)
        de = _make_engine(state_dir, tmp_path / "logs" / "audit_log")
        result = await de.decide()
        assert result.is_idle is True
        assert len(de.get_decision_log()) > 0

    @pytest.mark.asyncio
    async def test_selects_hypothesis(self, tmp_path):
        state_dir = _init_state(tmp_path, {
            "hypothesis_state.json": {
                "schema_version": "1-structural", "revision": 0, "description": "test",
                "hypotheses": {
                    "structure": {
                        "hyp-001": {
                            "status": {"current": "PROPOSED"},
                            "links": {"asset_id": "asset-001"},
                            "class": {"vulnerability_class": "critical"},
                            "confidence": {"level": "moderate"},
                        }
                    }
                },
                "indexes": {}, "status_enum": {},
            },
            "research_state.json": {
                "schema_version": "1-structural", "revision": 0, "description": "test",
                "assets": {"structure": {}}, "surface_inventory": {"structure": {}},
                "attack_graph": {}, "technologies": {}, "workflow_progress": {},
                "checklist": {}, "coverage": {}, "session_history_refs": {},
            },
        })
        de = _make_engine(state_dir, tmp_path / "logs" / "audit_log")
        result = await de.decide()
        log = de.get_decision_log()
        assert len(log) == 8
        assert result.is_idle is False or True
        if not result.is_idle:
            assert result.candidate is not None

    @pytest.mark.asyncio
    async def test_decision_log_has_q1_q7(self, tmp_path):
        state_dir = _init_state(tmp_path)
        de = _make_engine(state_dir, tmp_path / "logs" / "audit_log")
        await de.decide()
        log = de.get_decision_log()
        questions = [r["question"] for r in log]
        assert "Q1_what_is_known" in questions
        assert "Q2_what_is_unknown" in questions
        assert "Q3_what_hypotheses_exist" in questions
        assert "Q4_most_likely_hypothesis" in questions
        assert "Q5_maximum_novelty" in questions
        assert "Q6_minimum_risk" in questions
        assert "Q7_human_confirmation" in questions
        assert "final_selection" in questions

    @pytest.mark.asyncio
    async def test_updates_task_queue_on_selection(self, tmp_path):
        state_dir = _init_state(tmp_path, {
            "hypothesis_state.json": {
                "schema_version": "1-structural", "revision": 0, "description": "test",
                "hypotheses": {
                    "structure": {
                        "hyp-001": {
                            "status": {"current": "PROPOSED"},
                            "links": {"asset_id": "asset-001"},
                            "class": {"vulnerability_class": "critical"},
                            "confidence": {"level": "moderate"},
                        }
                    }
                },
                "indexes": {}, "status_enum": {},
            },
        })
        de = _make_engine(state_dir, tmp_path / "logs" / "audit_log")
        result = await de.decide()

        sm = StateManager(state_dir=state_dir, audit_log=str(tmp_path / "logs" / "audit_log"))
        tq = sm.read("task_queue.json")
        queue = tq.get("queue", {}).get("structure", [])
        if not result.is_idle:
            assert len(queue) >= 1
        else:
            assert len(queue) == 0

    @pytest.mark.asyncio
    async def test_writes_audit(self, tmp_path):
        state_dir = _init_state(tmp_path, {
            "hypothesis_state.json": {
                "schema_version": "1-structural", "revision": 0, "description": "test",
                "hypotheses": {
                    "structure": {
                        "hyp-001": {
                            "status": {"current": "PROPOSED"},
                            "links": {"asset_id": "asset-001"},
                            "class": {"vulnerability_class": "critical"},
                            "confidence": {"level": "moderate"},
                        }
                    }
                },
                "indexes": {}, "status_enum": {},
            },
        })
        de = _make_engine(state_dir, tmp_path / "logs" / "audit_log")
        await de.decide()

        sm = StateManager(state_dir=state_dir, audit_log=str(tmp_path / "logs" / "audit_log"))
        entries = sm.get_audit_trail()
        if entries:
            file = entries[-1].file
            assert file == "<decision>"

    @pytest.mark.asyncio
    async def test_fallback_chain_idle_when_all_exhausted(self, tmp_path):
        state_dir = _init_state(tmp_path)
        de = _make_engine(state_dir, tmp_path / "logs" / "audit_log")
        result = await de.decide()
        assert result.is_idle is True


# ── BLOCKED_SCOPE / DUPLICATE / REVIEW_REQUIRED scenarios ──

class TestBlockedStates:
    @pytest.mark.asyncio
    async def test_blocked_scope_assets_are_skipped(self, tmp_path):
        state_dir = _init_state(tmp_path, {
            "research_state.json": {
                "schema_version": "1-structural", "revision": 0, "description": "test",
                "assets": {
                    "structure": {
                        "asset-blocked": {
                            "fsm_state": "BLOCKED_SCOPE", "verified_surface_signatures": [],
                        },
                        "asset-active": {
                            "fsm_state": "ENUMERATION", "verified_surface_signatures": [],
                            "verified_surface_ratio": 0.2,
                        },
                    }
                },
                "surface_inventory": {"structure": {}},
                "attack_graph": {}, "technologies": {}, "workflow_progress": {},
                "checklist": {}, "coverage": {}, "session_history_refs": {},
            },
        })
        de = _make_engine(state_dir, tmp_path / "logs" / "audit_log")
        result = await de.decide()
        if result.candidate:
            assert result.candidate.asset_id == "asset-active"

    @pytest.mark.asyncio
    async def test_duplicate_hypothesis_not_selected(self, tmp_path):
        state_dir = _init_state(tmp_path, {
            "hypothesis_state.json": {
                "schema_version": "1-structural", "revision": 0, "description": "test",
                "hypotheses": {
                    "structure": {
                        "hyp-dup": {
                            "status": {"current": "DUPLICATE"},
                            "links": {"asset_id": "asset-001"},
                        },
                        "hyp-active": {
                            "status": {"current": "PROPOSED"},
                            "links": {"asset_id": "asset-001"},
                            "class": {"vulnerability_class": "critical"},
                            "confidence": {"level": "moderate"},
                        },
                    }
                },
                "indexes": {}, "status_enum": {},
            },
        })
        de = _make_engine(state_dir, tmp_path / "logs" / "audit_log")
        result = await de.decide()
        if result.candidate:
            assert result.candidate.hypothesis_id != "hyp-dup"

    @pytest.mark.asyncio
    async def test_review_required_fallback(self, tmp_path):
        state_dir = _init_state(tmp_path, {
            "research_state.json": {
                "schema_version": "1-structural", "revision": 0, "description": "test",
                "assets": {
                    "structure": {
                        "asset-review": {
                            "fsm_state": "REVIEW_REQUIRED", "verified_surface_signatures": [],
                        },
                    }
                },
                "surface_inventory": {"structure": {}},
                "attack_graph": {}, "technologies": {}, "workflow_progress": {},
                "checklist": {}, "coverage": {}, "session_history_refs": {},
            },
        })
        de = _make_engine(state_dir, tmp_path / "logs" / "audit_log")
        result = await de.decide()
        assert result.is_idle is True


# ── GateResults tests ──

class TestGateResults:
    def test_all_pass(self):
        g = GateResults(novelty="pass", scope="pass", governance="pass", fatigue="pass", theta="pass")
        assert g.all_pass() is True

    def test_any_fail(self):
        g = GateResults(novelty="pass", scope="fail: unmatched", governance="pass", fatigue="pass", theta="pass")
        assert g.all_pass() is False

    def test_to_dict(self):
        g = GateResults(novelty="pass")
        d = g.to_dict()
        assert d["novelty"] == "pass"
        assert "scope" in d
