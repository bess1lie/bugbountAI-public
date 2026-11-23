from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from framework.notifications.models import NotificationMessage

logger = logging.getLogger(__name__)


@dataclass
class DeliveryRecord:
    event: str
    title: str
    severity: str
    provider: str
    status: str
    latency_ms: float
    timestamp: float
    error: str | None = None
    retry_count: int = 0
    message_hash: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "event": self.event,
            "title": self.title,
            "severity": self.severity,
            "provider": self.provider,
            "status": self.status,
            "latency_ms": round(self.latency_ms, 2),
            "timestamp": self.timestamp,
            "datetime": datetime.fromtimestamp(self.timestamp).isoformat(),
            "error": self.error,
            "retry_count": self.retry_count,
            "message_hash": self.message_hash,
        }


@dataclass
class ProviderDeliveryStats:
    total_sent: int = 0
    total_failed: int = 0
    total_latency_ms: float = 0.0
    latency_samples: int = 0
    last_delivery_time: float | None = None
    last_error: str | None = None

    @property
    def average_latency_ms(self) -> float:
        if self.latency_samples == 0:
            return 0.0
        return round(self.total_latency_ms / self.latency_samples, 2)

    @property
    def success_rate(self) -> float:
        total = self.total_sent + self.total_failed
        if total == 0:
            return 1.0
        return round(self.total_sent / total, 4)

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_sent": self.total_sent,
            "total_failed": self.total_failed,
            "average_latency_ms": self.average_latency_ms,
            "success_rate": self.success_rate,
            "last_delivery_time": self.last_delivery_time,
            "last_error": self.last_error,
        }


class NotificationHistory:
    def __init__(self, max_records: int = 10000, persistence_path: str | Path | None = None):
        self._max_records = max_records
        self._persistence_path = Path(persistence_path) if persistence_path else None
        self._records: list[DeliveryRecord] = []
        self._provider_stats: dict[str, ProviderDeliveryStats] = {}
        self._records_by_event: dict[str, list[int]] = {}
        self._records_by_provider: dict[str, list[int]] = {}

    def record_delivery(
        self,
        message: NotificationMessage,
        provider: str,
        status: str,
        latency_ms: float = 0.0,
        error: str | None = None,
        retry_count: int = 0,
    ) -> None:
        record = DeliveryRecord(
            event=message.event.value,
            title=message.title,
            severity=message.severity.value,
            provider=provider,
            status=status,
            latency_ms=latency_ms,
            timestamp=time.time(),
            error=error,
            retry_count=retry_count,
            message_hash=str(hash((message.event.value, message.title, message.message))),
        )

        index = len(self._records)
        self._records.append(record)
        self._records_by_event.setdefault(record.event, []).append(index)
        self._records_by_provider.setdefault(provider, []).append(index)

        if provider not in self._provider_stats:
            self._provider_stats[provider] = ProviderDeliveryStats()
        stats = self._provider_stats[provider]
        if status == "sent":
            stats.total_sent += 1
            stats.total_latency_ms += latency_ms
            stats.latency_samples += 1
            stats.last_delivery_time = record.timestamp
        elif status == "failed":
            stats.total_failed += 1
            stats.last_error = error
            if latency_ms > 0:
                stats.total_latency_ms += latency_ms
                stats.latency_samples += 1

        if len(self._records) > self._max_records:
            self._trim()

        if self._persistence_path:
            self._persist()

    def get_recent(self, count: int = 50) -> list[dict[str, Any]]:
        return [r.to_dict() for r in self._records[-count:]]

    def get_by_event(self, event: str, count: int = 50) -> list[dict[str, Any]]:
        indices = self._records_by_event.get(event, [])[-count:]
        return [self._records[i].to_dict() for i in indices]

    def get_by_provider(self, provider: str, count: int = 50) -> list[dict[str, Any]]:
        indices = self._records_by_provider.get(provider, [])[-count:]
        return [self._records[i].to_dict() for i in indices]

    def get_provider_stats(self) -> dict[str, dict[str, Any]]:
        return {name: stats.to_dict() for name, stats in self._provider_stats.items()}

    def get_summary(self) -> dict[str, Any]:
        total_sent = sum(s.total_sent for s in self._provider_stats.values())
        total_failed = sum(s.total_failed for s in self._provider_stats.values())
        total_records = len(self._records)

        return {
            "total_records": total_records,
            "total_sent": total_sent,
            "total_failed": total_failed,
            "overall_success_rate": round(total_sent / (total_sent + total_failed), 4) if (total_sent + total_failed) > 0 else 1.0,
            "providers": self.get_provider_stats(),
            "events": {event: len(indices) for event, indices in self._records_by_event.items()},
            "max_records": self._max_records,
        }

    def get_stats(self) -> dict[str, Any]:
        return self.get_summary()

    def clear(self) -> None:
        self._records.clear()
        self._provider_stats.clear()
        self._records_by_event.clear()
        self._records_by_provider.clear()

    def _trim(self) -> None:
        excess = len(self._records) - self._max_records
        if excess <= 0:
            return
        self._records = self._records[excess:]

        for event, indices in self._records_by_event.items():
            self._records_by_event[event] = [i - excess for i in indices if i >= excess]
        for provider, indices in self._records_by_provider.items():
            self._records_by_provider[provider] = [i - excess for i in indices if i >= excess]

    def _persist(self) -> None:
        if not self._persistence_path:
            return
        try:
            from framework.paths import secure_directory

            secure_directory(self._persistence_path.parent)
            data = [r.to_dict() for r in self._records[-1000:]]
            with open(str(self._persistence_path), "w") as f:
                json.dump(data, f, indent=2)
            self._persistence_path.chmod(0o600)
        except Exception as e:
            logger.error("Failed to persist notification history: %s", e)

    @classmethod
    def load(cls, persistence_path: str | Path, max_records: int = 10000) -> NotificationHistory:
        history = cls(max_records=max_records, persistence_path=persistence_path)
        path = Path(persistence_path)
        if path.exists():
            try:
                with open(path) as f:
                    data = json.load(f)
                for entry in data[-max_records:]:
                    record = DeliveryRecord(
                        event=entry.get("event", ""),
                        title=entry.get("title", ""),
                        severity=entry.get("severity", "info"),
                        provider=entry.get("provider", ""),
                        status=entry.get("status", "unknown"),
                        latency_ms=entry.get("latency_ms", 0.0),
                        timestamp=entry.get("timestamp", 0.0),
                        error=entry.get("error"),
                        retry_count=entry.get("retry_count", 0),
                        message_hash=entry.get("message_hash", ""),
                    )
                    index = len(history._records)
                    history._records.append(record)
                    history._records_by_event.setdefault(record.event, []).append(index)
                    history._records_by_provider.setdefault(record.provider, []).append(index)

                    provider = record.provider
                    if provider not in history._provider_stats:
                        history._provider_stats[provider] = ProviderDeliveryStats()
                    stats = history._provider_stats[provider]
                    if record.status == "sent":
                        stats.total_sent += 1
                        stats.total_latency_ms += record.latency_ms
                        stats.latency_samples += 1
                        stats.last_delivery_time = record.timestamp
                    elif record.status == "failed":
                        stats.total_failed += 1
                        stats.last_error = record.error
            except Exception as e:
                logger.error("Failed to load notification history: %s", e)
        return history
