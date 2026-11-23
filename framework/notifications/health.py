from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)


@dataclass
class ProviderHealthRecord:
    provider_name: str
    enabled: bool = True
    success_count: int = 0
    failure_count: int = 0
    total_attempts: int = 0
    last_success_time: float | None = None
    last_failure_time: float | None = None
    last_error: str | None = None
    total_latency_ms: float = 0.0
    latency_samples: int = 0
    uptime_start: float = field(default_factory=time.time)
    consecutive_failures: int = 0
    recovery_attempts: int = 0

    @property
    def average_latency_ms(self) -> float:
        if self.latency_samples == 0:
            return 0.0
        return round(self.total_latency_ms / self.latency_samples, 2)

    @property
    def success_rate(self) -> float:
        if self.total_attempts == 0:
            return 1.0
        return round(self.success_count / self.total_attempts, 4)

    @property
    def uptime_seconds(self) -> float:
        return time.time() - self.uptime_start

    @property
    def is_healthy(self) -> bool:
        if self.recovery_attempts > 0 and self.consecutive_failures == 0:
            return True
        if self.total_attempts == 0:
            return True
        if self.consecutive_failures >= 5:
            return False
        return self.success_rate >= 0.5

    def record_success(self, latency_ms: float) -> None:
        self.success_count += 1
        self.total_attempts += 1
        self.last_success_time = time.time()
        self.total_latency_ms += latency_ms
        self.latency_samples += 1
        self.consecutive_failures = 0
        self.last_error = None

    def record_failure(self, error: str | None = None, latency_ms: float = 0.0) -> None:
        self.failure_count += 1
        self.total_attempts += 1
        self.last_failure_time = time.time()
        self.last_error = error
        self.consecutive_failures += 1
        if latency_ms > 0:
            self.total_latency_ms += latency_ms
            self.latency_samples += 1

    def record_recovery(self) -> None:
        self.recovery_attempts += 1
        self.consecutive_failures = 0
        self.last_error = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider_name": self.provider_name,
            "enabled": self.enabled,
            "success_count": self.success_count,
            "failure_count": self.failure_count,
            "total_attempts": self.total_attempts,
            "success_rate": self.success_rate,
            "average_latency_ms": self.average_latency_ms,
            "last_success_time": self.last_success_time,
            "last_failure_time": self.last_failure_time,
            "last_error": self.last_error,
            "uptime_seconds": round(self.uptime_seconds, 2),
            "consecutive_failures": self.consecutive_failures,
            "recovery_attempts": self.recovery_attempts,
            "is_healthy": self.is_healthy,
        }


@dataclass
class QueueHealthRecord:
    current_size: int = 0
    max_size: int = 1000
    processed_count: int = 0
    failed_count: int = 0
    dropped_count: int = 0
    peak_size: int = 0

    def update(self, size: int, max_size: int, processed: int, failed: int, dropped: int) -> None:
        self.current_size = size
        self.max_size = max_size
        self.processed_count = processed
        self.failed_count = failed
        self.dropped_count = dropped
        if size > self.peak_size:
            self.peak_size = size

    @property
    def utilization(self) -> float:
        if self.max_size == 0:
            return 0.0
        return round(self.current_size / self.max_size, 4)

    def to_dict(self) -> dict[str, Any]:
        return {
            "current_size": self.current_size,
            "max_size": self.max_size,
            "processed_count": self.processed_count,
            "failed_count": self.failed_count,
            "dropped_count": self.dropped_count,
            "peak_size": self.peak_size,
            "utilization": self.utilization,
        }


class NotificationHealthMonitor:
    def __init__(self, window_minutes: int = 60):
        self._window_minutes = window_minutes
        self._providers: dict[str, ProviderHealthRecord] = {}
        self._queue = QueueHealthRecord()
        self._start_time = time.time()
        self._total_notifications_sent = 0
        self._total_notifications_failed = 0
        self._dedup_stats: dict[str, Any] = {}

    def register_provider(self, provider_name: str) -> ProviderHealthRecord:
        if provider_name not in self._providers:
            self._providers[provider_name] = ProviderHealthRecord(provider_name=provider_name)
        return self._providers[provider_name]

    def record_success(self, provider_name: str, latency_ms: float = 0.0) -> None:
        record = self.register_provider(provider_name)
        record.record_success(latency_ms)
        self._total_notifications_sent += 1

    def record_failure(self, provider_name: str, error: str | None = None, latency_ms: float = 0.0) -> None:
        record = self.register_provider(provider_name)
        record.record_failure(error=error, latency_ms=latency_ms)
        self._total_notifications_failed += 1

    def record_recovery(self, provider_name: str) -> None:
        record = self.register_provider(provider_name)
        record.record_recovery()

    def update_queue_stats(
        self,
        size: int,
        max_size: int,
        processed: int,
        failed: int,
        dropped: int,
    ) -> None:
        self._queue.update(size, max_size, processed, failed, dropped)

    def update_dedup_stats(self, stats: dict[str, Any]) -> None:
        self._dedup_stats = stats

    def get_provider_health(self, provider_name: str) -> dict[str, Any] | None:
        record = self._providers.get(provider_name)
        if record:
            return record.to_dict()
        return None

    def get_unhealthy_providers(self) -> list[dict[str, Any]]:
        return [r.to_dict() for r in self._providers.values() if not r.is_healthy]

    def get_healthy_providers(self) -> list[dict[str, Any]]:
        return [r.to_dict() for r in self._providers.values() if r.is_healthy]

    def get_summary(self) -> dict[str, Any]:
        total_success = sum(r.success_count for r in self._providers.values())
        total_failure = sum(r.failure_count for r in self._providers.values())
        total_attempts = total_success + total_failure

        overall_avg_latency = 0.0
        latency_samples = 0
        for r in self._providers.values():
            if r.latency_samples > 0:
                overall_avg_latency += r.total_latency_ms
                latency_samples += r.latency_samples
        overall_avg_latency = round(overall_avg_latency / latency_samples, 2) if latency_samples > 0 else 0.0

        return {
            "uptime_seconds": round(time.time() - self._start_time, 2),
            "providers": {name: r.to_dict() for name, r in self._providers.items()},
            "queue": self._queue.to_dict(),
            "dedup": self._dedup_stats,
            "total_notifications_sent": self._total_notifications_sent,
            "total_notifications_failed": self._total_notifications_failed,
            "overall_success_rate": round(total_success / total_attempts, 4) if total_attempts > 0 else 1.0,
            "overall_average_latency_ms": overall_avg_latency,
            "unhealthy_provider_count": len(self.get_unhealthy_providers()),
            "healthy_provider_count": len(self.get_healthy_providers()),
        }

    def get_stats(self) -> dict[str, Any]:
        return self.get_summary()

    def to_dashboard(self) -> dict[str, Any]:
        summary = self.get_summary()
        providers_data: list[dict[str, Any]] = []
        for name, record in self._providers.items():
            providers_data.append({
                "name": name,
                "success_rate": record.success_rate,
                "avg_latency_ms": record.average_latency_ms,
                "total_attempts": record.total_attempts,
                "consecutive_failures": record.consecutive_failures,
                "is_healthy": record.is_healthy,
                "uptime_seconds": record.uptime_seconds,
            })
        return {
            "overview": {
                "uptime_seconds": summary["uptime_seconds"],
                "total_sent": summary["total_notifications_sent"],
                "total_failed": summary["total_notifications_failed"],
                "overall_success_rate": summary["overall_success_rate"],
                "overall_avg_latency_ms": summary["overall_average_latency_ms"],
                "healthy_providers": summary["healthy_provider_count"],
                "unhealthy_providers": summary["unhealthy_provider_count"],
            },
            "providers": providers_data,
            "queue": {
                "utilization": self._queue.utilization,
                "peak_utilization": round(self._queue.peak_size / max(self._queue.max_size, 1), 4),
                "dropped_count": self._queue.dropped_count,
                "failed_count": self._queue.failed_count,
            },
            "dedup": {
                "tracked": self._dedup_stats.get("tracked_messages", 0),
            },
            "window_minutes": self._window_minutes,
        }
