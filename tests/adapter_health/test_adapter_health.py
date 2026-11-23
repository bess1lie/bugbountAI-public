from __future__ import annotations

import pytest

from framework.adapter_health import AdapterHealthMetrics, AdapterHealthMonitor, AdapterStatus


@pytest.fixture
def monitor():
    AdapterHealthMonitor.reset_instance()
    monitor = AdapterHealthMonitor.get_instance()
    yield monitor
    AdapterHealthMonitor.reset_instance()


class TestAdapterHealthMetrics:
    def test_create_metrics(self) -> None:
        metrics = AdapterHealthMetrics(adapter_id="test_adapter")
        assert metrics.adapter_id == "test_adapter"
        assert metrics.status == AdapterStatus.HEALTHY
        assert metrics.total_calls == 0

    def test_record_success(self) -> None:
        metrics = AdapterHealthMetrics(adapter_id="test")
        metrics.record_success(100.0)
        assert metrics.total_calls == 1
        assert metrics.successful_calls == 1
        assert metrics.success_rate == 1.0
        assert metrics.avg_latency_ms == 100.0

    def test_record_failure(self) -> None:
        metrics = AdapterHealthMetrics(adapter_id="test")
        metrics.record_failure()
        assert metrics.total_calls == 1
        assert metrics.failed_calls == 1
        assert metrics.failure_rate == 1.0

    def test_record_crash(self) -> None:
        metrics = AdapterHealthMetrics(adapter_id="test")
        metrics.record_crash()
        assert metrics.crash_count == 1
        assert metrics.status == AdapterStatus.UNHEALTHY

    def test_consecutive_failures_degrade_status(self) -> None:
        metrics = AdapterHealthMetrics(adapter_id="test")
        for _ in range(3):
            metrics.record_failure()
        assert metrics.status == AdapterStatus.DEGRADED
        for _ in range(2):
            metrics.record_failure()
        assert metrics.status == AdapterStatus.UNHEALTHY

    def test_consecutive_successes_restore_status(self) -> None:
        metrics = AdapterHealthMetrics(adapter_id="test")
        metrics.status = AdapterStatus.DEGRADED
        for _ in range(3):
            metrics.record_success(50.0)
        assert metrics.status == AdapterStatus.HEALTHY

    def test_disable_restore(self) -> None:
        metrics = AdapterHealthMetrics(adapter_id="test")
        metrics.disable()
        assert metrics.status == AdapterStatus.DISABLED
        assert metrics.selection_score == 0.0

        metrics.restore()
        assert metrics.status == AdapterStatus.HEALTHY

    def test_selection_score(self) -> None:
        metrics = AdapterHealthMetrics(adapter_id="test")
        metrics.record_success(100.0)
        metrics.record_success(150.0)
        score = metrics.selection_score
        assert 0.0 <= score <= 1.0

    def test_to_dict(self) -> None:
        metrics = AdapterHealthMetrics(adapter_id="test")
        metrics.record_success(100.0)
        data = metrics.to_dict()
        assert data["adapter_id"] == "test"
        assert data["total_calls"] == 1
        assert "success_rate" in data


class TestAdapterHealthMonitor:
    def test_register_adapter(self, monitor: AdapterHealthMonitor) -> None:
        metrics = monitor.register_adapter("adapter1")
        assert metrics.adapter_id == "adapter1"

    def test_record_success(self, monitor: AdapterHealthMonitor) -> None:
        monitor.record_success("adapter1", 100.0)
        metrics = monitor.get_metrics("adapter1")
        assert metrics is not None
        assert metrics.successful_calls == 1

    def test_record_failure(self, monitor: AdapterHealthMonitor) -> None:
        monitor.record_failure("adapter1")
        metrics = monitor.get_metrics("adapter1")
        assert metrics is not None
        assert metrics.failed_calls == 1

    def test_record_crash(self, monitor: AdapterHealthMonitor) -> None:
        monitor.record_crash("adapter1")
        metrics = monitor.get_metrics("adapter1")
        assert metrics is not None
        assert metrics.crash_count == 1

    def test_disable_adapter(self, monitor: AdapterHealthMonitor) -> None:
        monitor.disable_adapter("adapter1")
        metrics = monitor.get_metrics("adapter1")
        assert metrics is not None
        assert metrics.status == AdapterStatus.DISABLED

    def test_restore_adapter(self, monitor: AdapterHealthMonitor) -> None:
        monitor.disable_adapter("adapter1")
        monitor.restore_adapter("adapter1")
        metrics = monitor.get_metrics("adapter1")
        assert metrics is not None
        assert metrics.status == AdapterStatus.HEALTHY

    def test_get_healthy_adapters(self, monitor: AdapterHealthMonitor) -> None:
        monitor.record_success("adapter1", 100.0)
        monitor.record_success("adapter2", 100.0)
        monitor.disable_adapter("adapter3")
        healthy = monitor.get_healthy_adapters()
        assert "adapter1" in healthy
        assert "adapter2" in healthy
        assert "adapter3" not in healthy

    def test_get_unhealthy_adapters(self, monitor: AdapterHealthMonitor) -> None:
        monitor.record_success("adapter1", 100.0)
        monitor.disable_adapter("adapter2")
        unhealthy = monitor.get_unhealthy_adapters()
        assert "adapter2" in unhealthy
        assert "adapter1" not in unhealthy

    def test_get_best_adapter(self, monitor: AdapterHealthMonitor) -> None:
        monitor.record_success("adapter1", 100.0)
        monitor.record_success("adapter2", 50.0)
        best = monitor.get_best_adapter()
        assert best is not None

    def test_auto_manage(self, monitor: AdapterHealthMonitor) -> None:
        for _ in range(5):
            monitor.record_failure("adapter1")
        monitor.auto_manage()
        metrics = monitor.get_metrics("adapter1")
        assert metrics is not None
        assert metrics.status == AdapterStatus.DISABLED

    def test_get_statistics(self, monitor: AdapterHealthMonitor) -> None:
        monitor.record_success("adapter1", 100.0)
        monitor.record_success("adapter2", 200.0)
        stats = monitor.get_statistics()
        assert stats["total_adapters"] == 2
        assert stats["healthy"] == 2

    def test_clear(self, monitor: AdapterHealthMonitor) -> None:
        monitor.record_success("adapter1", 100.0)
        monitor.clear()
        stats = monitor.get_statistics()
        assert stats["total_adapters"] == 0
