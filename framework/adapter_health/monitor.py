from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

logger = logging.getLogger(__name__)


class AdapterStatus(str, Enum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    UNHEALTHY = "unhealthy"
    DISABLED = "disabled"


@dataclass
class AdapterHealthMetrics:
    adapter_id: str
    status: AdapterStatus = AdapterStatus.HEALTHY
    total_calls: int = 0
    successful_calls: int = 0
    failed_calls: int = 0
    total_latency_ms: float = 0.0
    min_latency_ms: float = float("inf")
    max_latency_ms: float = 0.0
    crash_count: int = 0
    recovery_attempts: int = 0
    last_success_at: str = ""
    last_failure_at: str = ""
    last_crash_at: str = ""
    consecutive_failures: int = 0
    consecutive_successes: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def success_rate(self) -> float:
        if self.total_calls == 0:
            return 0.0
        return self.successful_calls / self.total_calls

    @property
    def failure_rate(self) -> float:
        if self.total_calls == 0:
            return 0.0
        return self.failed_calls / self.total_calls

    @property
    def avg_latency_ms(self) -> float:
        if self.successful_calls == 0:
            return 0.0
        return self.total_latency_ms / self.successful_calls

    @property
    def availability(self) -> float:
        return self.success_rate

    @property
    def selection_score(self) -> float:
        if self.status == AdapterStatus.DISABLED:
            return 0.0

        availability_score = self.success_rate * 0.4
        latency_score = max(0, 1.0 - (self.avg_latency_ms / 10000.0)) * 0.3
        stability_score = max(0, 1.0 - (self.crash_count / max(self.total_calls, 1))) * 0.3

        return availability_score + latency_score + stability_score

    def record_success(self, latency_ms: float) -> None:
        self.total_calls += 1
        self.successful_calls += 1
        self.total_latency_ms += latency_ms
        self.min_latency_ms = min(self.min_latency_ms, latency_ms)
        self.max_latency_ms = max(self.max_latency_ms, latency_ms)
        self.consecutive_successes += 1
        self.consecutive_failures = 0
        self.last_success_at = datetime.now(timezone.utc).isoformat()

        if self.consecutive_successes >= 3 and self.status == AdapterStatus.DEGRADED:
            self.status = AdapterStatus.HEALTHY

    def record_failure(self, latency_ms: float = 0.0) -> None:
        self.total_calls += 1
        self.failed_calls += 1
        if latency_ms > 0:
            self.total_latency_ms += latency_ms
        self.consecutive_failures += 1
        self.consecutive_successes = 0
        self.last_failure_at = datetime.now(timezone.utc).isoformat()

        if self.consecutive_failures >= 5:
            self.status = AdapterStatus.UNHEALTHY
        elif self.consecutive_failures >= 3:
            self.status = AdapterStatus.DEGRADED

    def record_crash(self) -> None:
        self.crash_count += 1
        self.last_crash_at = datetime.now(timezone.utc).isoformat()
        self.status = AdapterStatus.UNHEALTHY

    def record_recovery_attempt(self) -> None:
        self.recovery_attempts += 1

    def disable(self) -> None:
        self.status = AdapterStatus.DISABLED

    def restore(self) -> None:
        if self.status == AdapterStatus.DISABLED:
            self.status = AdapterStatus.HEALTHY
            self.consecutive_failures = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "adapter_id": self.adapter_id,
            "status": self.status.value,
            "total_calls": self.total_calls,
            "successful_calls": self.successful_calls,
            "failed_calls": self.failed_calls,
            "success_rate": round(self.success_rate, 4),
            "failure_rate": round(self.failure_rate, 4),
            "avg_latency_ms": round(self.avg_latency_ms, 2),
            "min_latency_ms": round(self.min_latency_ms, 2) if self.min_latency_ms != float("inf") else 0.0,
            "max_latency_ms": round(self.max_latency_ms, 2),
            "crash_count": self.crash_count,
            "recovery_attempts": self.recovery_attempts,
            "availability": round(self.availability, 4),
            "selection_score": round(self.selection_score, 4),
            "consecutive_failures": self.consecutive_failures,
            "consecutive_successes": self.consecutive_successes,
            "last_success_at": self.last_success_at,
            "last_failure_at": self.last_failure_at,
            "last_crash_at": self.last_crash_at,
        }


class AdapterHealthMonitor:
    _instance: AdapterHealthMonitor | None = None

    def __init__(self, failure_threshold: int = 5, recovery_threshold: int = 3):
        self._metrics: dict[str, AdapterHealthMetrics] = {}
        self._failure_threshold = failure_threshold
        self._recovery_threshold = recovery_threshold
        if AdapterHealthMonitor._instance is None:
            AdapterHealthMonitor._instance = self

    @classmethod
    def get_instance(cls) -> AdapterHealthMonitor:
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    @classmethod
    def reset_instance(cls) -> None:
        cls._instance = None

    def register_adapter(self, adapter_id: str) -> AdapterHealthMetrics:
        if adapter_id not in self._metrics:
            self._metrics[adapter_id] = AdapterHealthMetrics(adapter_id=adapter_id)
        return self._metrics[adapter_id]

    def get_metrics(self, adapter_id: str) -> AdapterHealthMetrics | None:
        return self._metrics.get(adapter_id)

    def record_success(self, adapter_id: str, latency_ms: float) -> None:
        metrics = self.register_adapter(adapter_id)
        metrics.record_success(latency_ms)

    def record_failure(self, adapter_id: str, latency_ms: float = 0.0) -> None:
        metrics = self.register_adapter(adapter_id)
        metrics.record_failure(latency_ms)

    def record_crash(self, adapter_id: str) -> None:
        metrics = self.register_adapter(adapter_id)
        metrics.record_crash()

    def disable_adapter(self, adapter_id: str) -> None:
        metrics = self.register_adapter(adapter_id)
        metrics.disable()
        logger.warning("Adapter %s disabled due to poor health", adapter_id)

    def restore_adapter(self, adapter_id: str) -> None:
        metrics = self.register_adapter(adapter_id)
        metrics.record_recovery_attempt()
        metrics.restore()
        logger.info("Adapter %s restored", adapter_id)

    def get_healthy_adapters(self) -> list[str]:
        return [
            adapter_id for adapter_id, metrics in self._metrics.items()
            if metrics.status in {AdapterStatus.HEALTHY, AdapterStatus.DEGRADED}
        ]

    def get_unhealthy_adapters(self) -> list[str]:
        return [
            adapter_id for adapter_id, metrics in self._metrics.items()
            if metrics.status in {AdapterStatus.UNHEALTHY, AdapterStatus.DISABLED}
        ]

    def get_best_adapter(self) -> str | None:
        healthy = self.get_healthy_adapters()
        if not healthy:
            return None
        return max(healthy, key=lambda aid: self._metrics[aid].selection_score)

    def auto_manage(self) -> None:
        for adapter_id, metrics in self._metrics.items():
            if metrics.consecutive_failures >= self._failure_threshold:
                if metrics.status != AdapterStatus.DISABLED:
                    self.disable_adapter(adapter_id)
            elif metrics.consecutive_successes >= self._recovery_threshold:
                if metrics.status == AdapterStatus.DISABLED:
                    self.restore_adapter(adapter_id)

    def get_all_metrics(self) -> dict[str, dict[str, Any]]:
        return {adapter_id: metrics.to_dict() for adapter_id, metrics in self._metrics.items()}

    def get_statistics(self) -> dict[str, Any]:
        total = len(self._metrics)
        healthy = len(self.get_healthy_adapters())
        unhealthy = len(self.get_unhealthy_adapters())
        return {
            "total_adapters": total,
            "healthy": healthy,
            "unhealthy": unhealthy,
            "avg_success_rate": (
                sum(m.success_rate for m in self._metrics.values()) / total if total > 0 else 0.0
            ),
            "avg_latency_ms": (
                sum(m.avg_latency_ms for m in self._metrics.values()) / total if total > 0 else 0.0
            ),
            "total_crashes": sum(m.crash_count for m in self._metrics.values()),
        }

    def clear(self) -> None:
        self._metrics.clear()
