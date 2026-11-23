from __future__ import annotations

import logging
from typing import Any

from framework.metrics.collector import MetricsCollector as MetricCollector

logger = logging.getLogger(__name__)


class QualityMetrics:
    _instance: QualityMetrics | None = None

    def __init__(self):
        self._collector = MetricCollector.get_instance()
        self._finding_count: int = 0
        self._confirmed_count: int = 0
        self._false_positive_count: int = 0
        self._duplicate_count: int = 0
        self._total_evidence: int = 0
        self._total_artifacts: int = 0
        self._confidence_sum: float = 0.0
        self._severity_sum: float = 0.0
        self._runtime_sum: float = 0.0
        self._execution_depth_sum: float = 0.0
        self._review_count: int = 0
        self._review_quality_sum: float = 0.0
        self._report_count: int = 0
        self._report_quality_sum: float = 0.0
        self._planner_complexity_sum: float = 0.0
        self._graph_size_sum: float = 0.0

        if QualityMetrics._instance is None:
            QualityMetrics._instance = self

    @classmethod
    def get_instance(cls) -> QualityMetrics:
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    @classmethod
    def reset_instance(cls) -> None:
        cls._instance = None

    def record_finding(self, confidence: float, severity: float, evidence_count: int = 0) -> None:
        self._finding_count += 1
        self._confidence_sum += confidence
        self._severity_sum += severity
        self._total_evidence += evidence_count

        self._collector.record_value("finding_count", self._finding_count)
        self._collector.record_value("avg_confidence", self.average_confidence)
        self._collector.record_value("avg_severity", self.average_severity)

    def record_confirmed_finding(self) -> None:
        self._confirmed_count += 1
        self._collector.record_value("confirmed_findings", self._confirmed_count)

    def record_false_positive(self) -> None:
        self._false_positive_count += 1
        self._collector.record_value("false_positives", self._false_positive_count)

    def record_duplicate(self) -> None:
        self._duplicate_count += 1
        self._collector.record_value("duplicates", self._duplicate_count)

    def record_artifact(self) -> None:
        self._total_artifacts += 1
        self._collector.record_value("artifacts", self._total_artifacts)

    def record_runtime(self, runtime_ms: float) -> None:
        self._runtime_sum += runtime_ms
        self._collector.record_value("runtime_ms", runtime_ms, unit="milliseconds")

    def record_execution_depth(self, depth: int) -> None:
        self._execution_depth_sum += depth
        self._collector.record_value("execution_depth", depth)

    def record_review(self, quality_score: float) -> None:
        self._review_count += 1
        self._review_quality_sum += quality_score
        self._collector.record_value("review_quality", quality_score)

    def record_report(self, quality_score: float) -> None:
        self._report_count += 1
        self._report_quality_sum += quality_score
        self._collector.record_value("report_quality", quality_score)

    def record_planner_complexity(self, complexity: float) -> None:
        self._planner_complexity_sum += complexity
        self._collector.record_value("planner_complexity", complexity)

    def record_graph_size(self, size: int) -> None:
        self._graph_size_sum += size
        self._collector.record_value("graph_size", size)

    @property
    def finding_rate(self) -> float:
        return float(self._finding_count)

    @property
    def confirmation_rate(self) -> float:
        if self._finding_count == 0:
            return 0.0
        return self._confirmed_count / self._finding_count

    @property
    def false_positive_rate(self) -> float:
        if self._finding_count == 0:
            return 0.0
        return self._false_positive_count / self._finding_count

    @property
    def duplicate_rate(self) -> float:
        if self._finding_count == 0:
            return 0.0
        return self._duplicate_count / self._finding_count

    @property
    def average_confidence(self) -> float:
        if self._finding_count == 0:
            return 0.0
        return self._confidence_sum / self._finding_count

    @property
    def average_severity(self) -> float:
        if self._finding_count == 0:
            return 0.0
        return self._severity_sum / self._finding_count

    @property
    def average_runtime(self) -> float:
        if self._finding_count == 0:
            return 0.0
        return self._runtime_sum / self._finding_count

    @property
    def average_execution_depth(self) -> float:
        if self._finding_count == 0:
            return 0.0
        return self._execution_depth_sum / self._finding_count

    @property
    def average_planner_complexity(self) -> float:
        if self._finding_count == 0:
            return 0.0
        return self._planner_complexity_sum / self._finding_count

    @property
    def average_graph_size(self) -> float:
        if self._finding_count == 0:
            return 0.0
        return self._graph_size_sum / self._finding_count

    @property
    def average_review_quality(self) -> float:
        if self._review_count == 0:
            return 0.0
        return self._review_quality_sum / self._review_count

    @property
    def average_report_quality(self) -> float:
        if self._report_count == 0:
            return 0.0
        return self._report_quality_sum / self._report_count

    def get_summary(self) -> dict[str, Any]:
        return {
            "finding_rate": self.finding_rate,
            "confirmation_rate": round(self.confirmation_rate, 4),
            "false_positive_rate": round(self.false_positive_rate, 4),
            "duplicate_rate": round(self.duplicate_rate, 4),
            "total_evidence": self._total_evidence,
            "total_artifacts": self._total_artifacts,
            "average_confidence": round(self.average_confidence, 4),
            "average_severity": round(self.average_severity, 4),
            "average_runtime_ms": round(self.average_runtime, 2),
            "average_execution_depth": round(self.average_execution_depth, 2),
            "average_planner_complexity": round(self.average_planner_complexity, 4),
            "average_graph_size": round(self.average_graph_size, 2),
            "average_review_quality": round(self.average_review_quality, 4),
            "average_report_quality": round(self.average_report_quality, 4),
            "total_findings": self._finding_count,
            "confirmed_findings": self._confirmed_count,
            "false_positives": self._false_positive_count,
            "duplicates": self._duplicate_count,
            "reviews": self._review_count,
            "reports": self._report_count,
        }

    def clear(self) -> None:
        self._finding_count = 0
        self._confirmed_count = 0
        self._false_positive_count = 0
        self._duplicate_count = 0
        self._total_evidence = 0
        self._total_artifacts = 0
        self._confidence_sum = 0.0
        self._severity_sum = 0.0
        self._runtime_sum = 0.0
        self._execution_depth_sum = 0.0
        self._review_count = 0
        self._review_quality_sum = 0.0
        self._report_count = 0
        self._report_quality_sum = 0.0
        self._planner_complexity_sum = 0.0
        self._graph_size_sum = 0.0
