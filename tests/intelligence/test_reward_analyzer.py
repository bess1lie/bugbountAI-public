from __future__ import annotations

from framework.intelligence.models import RankedHypothesis
from framework.intelligence.reward_analyzer import RewardAnalyzer

def test_reward_analyzer_base_categories():
    analyzer = RewardAnalyzer()
    
    # Critical
    h_crit = RankedHypothesis("h1", "T1", "D1", 0.5, 5.0, 0.5, 0.5, "CRITICAL", 1, 1, 1.0, 0.5, "E1")
    # 5000 * (0.8 + 0.5*0.4) = 5000 * 1.0 = 5000
    assert analyzer.calculate_reward(h_crit) == 5000

    # High
    h_high = RankedHypothesis("h2", "T2", "D2", 0.5, 5.0, 0.5, 0.5, "HIGH", 1, 1, 1.0, 0.5, "E2")
    # 2000 * 1.0 = 2000
    assert analyzer.calculate_reward(h_high) == 2000

    # Medium
    h_med = RankedHypothesis("h3", "T3", "D3", 0.5, 5.0, 0.5, 0.5, "MEDIUM", 1, 1, 1.0, 0.5, "E3")
    # 500 * 1.0 = 500
    assert analyzer.calculate_reward(h_med) == 500

    # Low
    h_low = RankedHypothesis("h4", "T4", "D4", 0.5, 5.0, 0.5, 0.5, "LOW", 1, 1, 1.0, 0.5, "E4")
    # 100 * 1.0 = 100
    assert analyzer.calculate_reward(h_low) == 100

def test_reward_analyzer_exploitability_impact():
    analyzer = RewardAnalyzer()
    
    # Easy exploit (exploitability = 1.0)
    h_easy = RankedHypothesis("h1", "T1", "D1", 0.5, 5.0, 0.5, 1.0, "HIGH", 1, 1, 1.0, 0.5, "E1")
    # 2000 * (0.8 + 1.0*0.4) = 2000 * 1.2 = 2400
    assert analyzer.calculate_reward(h_easy) == 2400

    # Hard exploit (exploitability = 0.0)
    h_hard = RankedHypothesis("h2", "T2", "D2", 0.5, 5.0, 0.5, 0.0, "HIGH", 1, 1, 1.0, 0.5, "E2")
    # 2000 * (0.8 + 0.0*0.4) = 2000 * 0.8 = 1600
    assert analyzer.calculate_reward(h_hard) == 1600

def test_reward_analyzer_defaults():
    analyzer = RewardAnalyzer()
    # Unknown risk label
    h_unk = RankedHypothesis("h1", "T1", "D1", 0.5, 5.0, 0.5, 0.5, "UNKNOWN", 1, 1, 1.0, 0.5, "E1")
    # Default Medium: 500 * 1.0 = 500
    assert analyzer.calculate_reward(h_unk) == 500

def test_reward_analyzer_process_list():
    analyzer = RewardAnalyzer()
    h1 = RankedHypothesis("h1", "T1", "D1", 0.9, 9.0, 0.9, 0.5, "CRITICAL", 1, 1, 1.0, 0.9, "E1")
    h2 = RankedHypothesis("h2", "T2", "D2", 0.1, 1.0, 0.1, 0.5, "LOW", 0, 0, 1.0, 0.1, "E2")
    
    results = analyzer.process_hypotheses([h1, h2])
    assert results[0].reward_estimate > results[1].reward_estimate
    assert results[1].reward_estimate >= 0
