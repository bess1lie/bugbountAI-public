from __future__ import annotations


from framework.decision_engine.models import CandidateAnnotation


VALUE_SCORE = {"none": 0.0, "very_low": 0.1, "low": 0.25, "moderate": 0.5, "high": 0.75, "very_high": 1.0}
SCOPE_CONFIDENCE_SCORE = {"explicit_match": 1.0, "wildcard_match": 0.8, "ambiguous": 0.0, "unmatched": 0.0}
NOVELTY_SCORE = {"none": 0.0, "incremental": 0.4, "high": 1.0}


class PriorityWeights:
    def __init__(
        self,
        expected_value: float = 0.30,
        confidence: float = 0.15,
        novelty: float = 0.25,
        cost_discount: float = 0.15,
        risk_discount: float = 0.15,
    ):
        self.expected_value = expected_value
        self.confidence = confidence
        self.novelty = novelty
        self.cost_discount = cost_discount
        self.risk_discount = risk_discount

    def to_dict(self) -> dict[str, float]:
        return {
            "expected_value": self.expected_value,
            "confidence": self.confidence,
            "novelty": self.novelty,
            "cost_discount": self.cost_discount,
            "risk_discount": self.risk_discount,
        }

    @classmethod
    def default(cls) -> PriorityWeights:
        return cls()


STRATEGY_WEIGHTS: dict[str, PriorityWeights] = {
    "recon": PriorityWeights(
        expected_value=0.20, confidence=0.10, novelty=0.35,
        cost_discount=0.20, risk_discount=0.15,
    ),
    "enumeration": PriorityWeights(
        expected_value=0.25, confidence=0.15, novelty=0.30,
        cost_discount=0.15, risk_discount=0.15,
    ),
    "validation": PriorityWeights(
        expected_value=0.35, confidence=0.25, novelty=0.15,
        cost_discount=0.10, risk_discount=0.15,
    ),
    "graphql": PriorityWeights(
        expected_value=0.30, confidence=0.15, novelty=0.25,
        cost_discount=0.15, risk_discount=0.15,
    ),
    "hypothesis": PriorityWeights(
        expected_value=0.25, confidence=0.20, novelty=0.20,
        cost_discount=0.15, risk_discount=0.20,
    ),
    "evidence": PriorityWeights(
        expected_value=0.20, confidence=0.30, novelty=0.15,
        cost_discount=0.15, risk_discount=0.20,
    ),
}

BENCHMARK_VALUES: dict[str, float] = {
    "surface_discovery": 0.7,
    "enumeration": 0.6,
    "graphql": 0.8,
    "validation": 0.5,
    "hypothesis_validation": 0.4,
    "evidence_collection": 0.3,
}

THETA = 0.15


class PriorityModel:
    def __init__(self, weights: PriorityWeights | None = None):
        self.weights = weights or PriorityWeights.default()
        self.theta = THETA

    def compute(self, annotation: CandidateAnnotation, vulnerability_type: str = "") -> float:
        value = VALUE_SCORE.get(annotation.expected_value, 0.0)
        confidence = VALUE_SCORE.get(annotation.confidence, 0.0)
        novelty = NOVELTY_SCORE.get(annotation.novelty, 0.0)
        cost_val = VALUE_SCORE.get(annotation.cost, 0.5)
        risk_val = VALUE_SCORE.get(annotation.risk, 0.0)

        score = (
            self.weights.expected_value * value
            + self.weights.confidence * confidence
            + self.weights.novelty * novelty
        )

        discount = (
            self.weights.cost_discount * cost_val
            + self.weights.risk_discount * risk_val
        )

        final = max(0.0, score - discount)
        return final

    def passes_theta(self, score: float) -> bool:
        return score >= self.theta

    def set_theta(self, threshold: float) -> None:
        self.theta = threshold
