from __future__ import annotations

import json
from abc import ABC, abstractmethod

from framework.decision_engine.models import Candidate, DecisionResult
from framework.decision_engine.priority import PriorityModel
from framework.core.llm_client import LLMClient
from framework.prompts import render_prompt


class BaseStrategy(ABC):
    name: str = ""

    @abstractmethod
    async def select(self, candidates: list[Candidate], priority_model: PriorityModel) -> DecisionResult:
        ...


class DeterministicStrategy(BaseStrategy):
    name = "deterministic"

    async def select(self, candidates: list[Candidate], priority_model: PriorityModel) -> DecisionResult:
        if not candidates:
            return DecisionResult.idle(reason="No candidates after gating")

        ranked = sorted(candidates, key=lambda c: c.priority_score, reverse=True)

        best = ranked[0]
        if not priority_model.passes_theta(best.priority_score):
            return DecisionResult.idle(
                reason=f"Best candidate {best.task_id} score {best.priority_score:.3f} below THETA",
                fallback_step="theta_fallback",
            )

        ties = [c for c in ranked if c.priority_score == best.priority_score]
        if len(ties) > 1:
            tied_ids = [c.task_id for c in ties]
            tied_ids.sort()
            best = next(c for c in ties if c.task_id == tied_ids[0])

            next_tier = [c for c in ties if c.task_id != best.task_id]
            for c in next_tier:
                c.rationale = "Tie-broken: deferred to Planner for mixed strategy analysis"

        return DecisionResult.selected(best)


class LLMAdvisoryStrategy(BaseStrategy):
    name = "llm_advisory"

    def __init__(self, llm_client: LLMClient | None = None, system_prompt: str = ""):
        self.llm = llm_client or LLMClient()
        self._system_prompt_override = system_prompt

    async def select(self, candidates: list[Candidate], priority_model: PriorityModel) -> DecisionResult:
        fallback = DeterministicStrategy()

        if not candidates:
            return await fallback.select(candidates, priority_model)

        ranked = sorted(candidates, key=lambda c: c.priority_score, reverse=True)
        best_deterministic = ranked[0] if ranked else None
        if not best_deterministic or not priority_model.passes_theta(best_deterministic.priority_score):
            return await fallback.select(candidates, priority_model)

        try:
            candidates_data = [
                {"task_id": c.task_id, "source_pool": c.source_pool,
                 "priority_score": c.priority_score, "rationale": c.rationale}
                for c in ranked[:5]
            ]

            render_result = render_prompt(
                "decision.select_next_action",
                {"candidates_json": json.dumps(candidates_data)},
            )

            system_msg = self._system_prompt_override or render_result.rendered_system

            provider = getattr(self.llm, '_provider', self.llm)
            from framework.core.llm_client import MockProvider
            if not isinstance(provider, MockProvider):
                result = await self.llm.generate_json(
                    prompt=render_result.rendered_prompt,
                    system=system_msg,
                )
                llm_id = result.get("task_id") if isinstance(result, dict) else None
                if llm_id and any(c.task_id == llm_id for c in ranked):
                    matched = next(c for c in ranked if c.task_id == llm_id)
                    matched.rationale += " | LLM advisory confirmed"
                    return DecisionResult.selected(matched)
        except Exception:
            pass

        return await fallback.select(candidates, priority_model)


def get_strategy(name: str = "deterministic", llm_client: LLMClient | None = None, system_prompt: str = "") -> BaseStrategy:
    strategies: dict[str, type[BaseStrategy]] = {
        "deterministic": DeterministicStrategy,
        "llm_advisory": LLMAdvisoryStrategy,
    }
    cls = strategies.get(name, DeterministicStrategy)
    if cls is LLMAdvisoryStrategy:
        return cls(llm_client=llm_client, system_prompt=system_prompt)
    return cls()
