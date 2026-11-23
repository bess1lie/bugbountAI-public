from __future__ import annotations

import enum
import json
import logging
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Generator

logger = logging.getLogger(__name__)


class BudgetStatus(enum.Enum):
    WITHIN_BUDGET = "within_budget"
    WARNING = "warning"
    EXCEEDED = "exceeded"


@dataclass
class PerformanceBudget:
    component: str
    budget_ms: float
    warning_threshold: float = 0.8
    measurements: list[float] = field(default_factory=list)
    violations: int = 0
    warnings: int = 0
    last_measurement_ms: float = 0.0

    @property
    def avg_ms(self) -> float:
        return sum(self.measurements) / len(self.measurements) if self.measurements else 0.0

    @property
    def max_ms(self) -> float:
        return max(self.measurements) if self.measurements else 0.0

    @property
    def min_ms(self) -> float:
        return min(self.measurements) if self.measurements else 0.0

    @property
    def status(self) -> BudgetStatus:
        if not self.measurements:
            return BudgetStatus.WITHIN_BUDGET
        latest = self.measurements[-1]
        if latest > self.budget_ms:
            return BudgetStatus.EXCEEDED
        if latest > self.budget_ms * self.warning_threshold:
            return BudgetStatus.WARNING
        return BudgetStatus.WITHIN_BUDGET

    def record_measurement(self, elapsed_ms: float) -> None:
        self.last_measurement_ms = elapsed_ms
        self.measurements.append(elapsed_ms)
        if elapsed_ms > self.budget_ms:
            self.violations += 1
        elif elapsed_ms > self.budget_ms * self.warning_threshold:
            self.warnings += 1

    def to_dict(self) -> dict[str, Any]:
        return {
            "component": self.component,
            "budget_ms": self.budget_ms,
            "warning_threshold": self.warning_threshold,
            "status": self.status.value,
            "last_measurement_ms": self.last_measurement_ms,
            "avg_ms": self.avg_ms,
            "max_ms": self.max_ms,
            "min_ms": self.min_ms,
            "violations": self.violations,
            "warnings": self.warnings,
            "measurements_count": len(self.measurements),
        }


class PerformanceMonitor:
    _instance: PerformanceMonitor | None = None

    def __init__(self):
        self._budgets: dict[str, PerformanceBudget] = {
            "decision_engine": PerformanceBudget("decision_engine", 100.0),
            "planner": PerformanceBudget("planner", 300.0),
            "state_manager_write": PerformanceBudget("state_manager_write", 20.0),
            "recovery": PerformanceBudget("recovery", 3000.0),
            "attack_graph": PerformanceBudget("attack_graph", 1000.0),
            "prompt_registry_lookup": PerformanceBudget("prompt_registry_lookup", 10.0),
            "knowledge_lookup": PerformanceBudget("knowledge_lookup", 50.0),
            "reviewer": PerformanceBudget("reviewer", 2000.0),
        }
        PerformanceMonitor._instance = self

    @classmethod
    def get_instance(cls) -> PerformanceMonitor:
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    @classmethod
    def reset_instance(cls) -> None:
        cls._instance = None

    def get_all_budgets(self) -> dict[str, PerformanceBudget]:
        return dict(self._budgets)

    def get_budget(self, component: str) -> PerformanceBudget | None:
        return self._budgets.get(component)

    def register_budget(self, component: str, budget_ms: float, warning_threshold: float = 0.8) -> PerformanceBudget:
        budget = PerformanceBudget(component, budget_ms, warning_threshold)
        self._budgets[component] = budget
        return budget

    def record_measurement(self, component: str, elapsed_ms: float) -> PerformanceBudget | None:
        budget = self._budgets.get(component)
        if budget:
            budget.record_measurement(elapsed_ms)
        else:
            budget = self.register_budget(component, elapsed_ms * 2)
            budget.record_measurement(elapsed_ms)
        return budget

    @contextmanager
    def measure(self, component: str) -> Generator[None, None, None]:
        start = time.monotonic()
        try:
            yield
        finally:
            elapsed_ms = (time.monotonic() - start) * 1000
            self.record_measurement(component, elapsed_ms)

    def get_violations(self) -> list[PerformanceBudget]:
        return [b for b in self._budgets.values() if b.violations > 0]

    def get_warnings(self) -> list[PerformanceBudget]:
        return [b for b in self._budgets.values() if b.warnings > 0]

    def get_summary(self) -> dict[str, Any]:
        total = len(self._budgets)
        within = sum(1 for b in self._budgets.values() if b.status == BudgetStatus.WITHIN_BUDGET)
        warning = sum(1 for b in self._budgets.values() if b.status == BudgetStatus.WARNING)
        exceeded = sum(1 for b in self._budgets.values() if b.status == BudgetStatus.EXCEEDED)
        return {
            "total_components": total,
            "within_budget": within,
            "warning": warning,
            "exceeded": exceeded,
            "compliance_rate": round(within / total * 100, 1) if total else 100.0,
            "budgets": {name: b.to_dict() for name, b in self._budgets.items()},
        }

    def clear(self) -> None:
        for budget in self._budgets.values():
            budget.measurements.clear()
            budget.last_measurement_ms = 0.0
            budget.violations = 0
            budget.warnings = 0

    def save(self, file_path: str | Path) -> None:
        fpath = Path(file_path)
        fpath.parent.mkdir(parents=True, exist_ok=True)
        data = {name: b.to_dict() for name, b in self._budgets.items()}
        fpath.write_text(json.dumps(data, indent=2, ensure_ascii=False))


@contextmanager
def measure_performance(component: str) -> Generator[None, None, None]:
    monitor = PerformanceMonitor.get_instance()
    with monitor.measure(component):
        yield
