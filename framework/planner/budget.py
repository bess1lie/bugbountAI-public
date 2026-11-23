from __future__ import annotations


from framework.planner.models import Subtask


COST_TABLE: dict[str, dict[str, str]] = {
    "subfinder": {"cost": "low", "tokens": "low", "time": "medium"},
    "dnsx": {"cost": "low", "tokens": "low", "time": "low"},
    "httpx": {"cost": "low", "tokens": "medium", "time": "medium"},
    "katana": {"cost": "medium", "tokens": "high", "time": "high"},
    "ffuf": {"cost": "medium", "tokens": "medium", "time": "medium"},
    "graphql_discovery": {"cost": "low", "tokens": "low", "time": "low"},
    "graphql_introspection": {"cost": "low", "tokens": "medium", "time": "medium"},
    "graphql_risk_analysis": {"cost": "none", "tokens": "low", "time": "low"},
    "tech_discovery": {"cost": "low", "tokens": "low", "time": "low"},
}

WEIGHT_ORDER: dict[str, int] = {
    "none": 0, "low": 1, "medium": 2, "high": 3,
}


class BudgetEstimator:
    @staticmethod
    def estimate(capability_id: str) -> dict[str, str]:
        return dict(COST_TABLE.get(capability_id, {"cost": "medium", "tokens": "medium", "time": "medium"}))

    @staticmethod
    def estimate_plan(subtasks: list[Subtask]) -> dict[str, str]:
        if not subtasks:
            return {"estimated_cost": "none", "estimated_tokens": "none", "estimated_time": "none"}

        max_cost = "none"
        max_tokens = "none"
        max_time = "none"

        for st in subtasks:
            est = BudgetEstimator.estimate(st.capability_id)
            if WEIGHT_ORDER.get(est.get("cost", "low"), 1) > WEIGHT_ORDER.get(max_cost, 0):
                max_cost = est.get("cost", "low")
            if WEIGHT_ORDER.get(est.get("tokens", "low"), 1) > WEIGHT_ORDER.get(max_tokens, 0):
                max_tokens = est.get("tokens", "low")
            if WEIGHT_ORDER.get(est.get("time", "low"), 1) > WEIGHT_ORDER.get(max_time, 0):
                max_time = est.get("time", "low")

        return {
            "estimated_cost": max_cost,
            "estimated_tokens": max_tokens,
            "estimated_time": max_time,
        }

    @staticmethod
    def estimate_information_gain(source_pool: str, priority_score: float) -> str:
        if source_pool in ("hypothesis", "approval_resume") or priority_score >= 0.7:
            return "high"
        if source_pool in ("surface_gap", "surface_analysis", "tech_discovery") or priority_score >= 0.4:
            return "incremental"
        return "low"
