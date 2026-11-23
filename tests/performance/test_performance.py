from __future__ import annotations

import time

import pytest

from framework.performance import (
    BudgetStatus,
    PerformanceBudget,
    PerformanceMonitor,
    measure_performance,
)


@pytest.fixture
def monitor():
    PerformanceMonitor.reset_instance()
    monitor = PerformanceMonitor.get_instance()
    yield monitor
    PerformanceMonitor.reset_instance()


class TestPerformanceBudget:
    def test_create_budget(self) -> None:
        budget = PerformanceBudget(component="test", budget_ms=100.0)
        assert budget.component == "test"
        assert budget.budget_ms == 100.0
        assert budget.status == BudgetStatus.WITHIN_BUDGET

    def test_record_measurement_within_budget(self) -> None:
        budget = PerformanceBudget(component="test", budget_ms=100.0)
        budget.record_measurement(50.0)
        assert budget.status == BudgetStatus.WITHIN_BUDGET
        assert budget.violations == 0

    def test_record_measurement_warning(self) -> None:
        budget = PerformanceBudget(component="test", budget_ms=100.0, warning_threshold=0.8)
        budget.record_measurement(85.0)
        assert budget.status == BudgetStatus.WARNING
        assert budget.warnings == 1

    def test_record_measurement_exceeded(self) -> None:
        budget = PerformanceBudget(component="test", budget_ms=100.0)
        budget.record_measurement(150.0)
        assert budget.status == BudgetStatus.EXCEEDED
        assert budget.violations == 1

    def test_avg_ms(self) -> None:
        budget = PerformanceBudget(component="test", budget_ms=100.0)
        budget.record_measurement(50.0)
        budget.record_measurement(150.0)
        assert budget.avg_ms == 100.0

    def test_max_min_ms(self) -> None:
        budget = PerformanceBudget(component="test", budget_ms=100.0)
        budget.record_measurement(50.0)
        budget.record_measurement(150.0)
        assert budget.max_ms == 150.0
        assert budget.min_ms == 50.0

    def test_to_dict(self) -> None:
        budget = PerformanceBudget(component="test", budget_ms=100.0)
        budget.record_measurement(50.0)
        data = budget.to_dict()
        assert data["component"] == "test"
        assert data["budget_ms"] == 100.0
        assert "status" in data


class TestPerformanceMonitor:
    def test_default_budgets(self, monitor: PerformanceMonitor) -> None:
        budgets = monitor.get_all_budgets()
        assert "decision_engine" in budgets
        assert "planner" in budgets
        assert "prompt_registry_lookup" in budgets
        assert "knowledge_lookup" in budgets
        assert "reviewer" in budgets
        assert "state_manager_write" in budgets
        assert "recovery" in budgets
        assert "attack_graph" in budgets

    def test_register_budget(self, monitor: PerformanceMonitor) -> None:
        monitor.register_budget("custom_component", budget_ms=500.0)
        budget = monitor.get_budget("custom_component")
        assert budget is not None
        assert budget.budget_ms == 500.0

    def test_record_measurement(self, monitor: PerformanceMonitor) -> None:
        monitor.record_measurement("decision_engine", 50.0)
        budget = monitor.get_budget("decision_engine")
        assert budget is not None
        assert budget.last_measurement_ms == 50.0

    def test_measure_context(self, monitor: PerformanceMonitor) -> None:
        with monitor.measure("decision_engine"):
            time.sleep(0.01)
        budget = monitor.get_budget("decision_engine")
        assert budget is not None
        assert budget.last_measurement_ms > 0

    def test_get_violations(self, monitor: PerformanceMonitor) -> None:
        monitor.record_measurement("decision_engine", 150.0)
        violations = monitor.get_violations()
        assert len(violations) > 0

    def test_get_warnings(self, monitor: PerformanceMonitor) -> None:
        monitor.record_measurement("decision_engine", 85.0)
        warnings = monitor.get_warnings()
        assert len(warnings) > 0

    def test_get_summary(self, monitor: PerformanceMonitor) -> None:
        monitor.record_measurement("decision_engine", 50.0)
        monitor.record_measurement("planner", 350.0)
        summary = monitor.get_summary()
        assert "total_components" in summary
        assert "within_budget" in summary
        assert "compliance_rate" in summary

    def test_clear(self, monitor: PerformanceMonitor) -> None:
        monitor.record_measurement("decision_engine", 50.0)
        monitor.clear()
        budget = monitor.get_budget("decision_engine")
        assert budget is not None
        assert budget.last_measurement_ms == 0.0
        assert len(budget.measurements) == 0


class TestMeasurePerformance:
    def test_measure_performance_function(self, monitor: PerformanceMonitor) -> None:
        with measure_performance("decision_engine"):
            time.sleep(0.01)
        budget = monitor.get_budget("decision_engine")
        assert budget is not None
        assert budget.last_measurement_ms > 0
