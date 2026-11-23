from __future__ import annotations

import json
import threading
from enum import Enum
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
import time
import logging

from framework.paths import get_metrics_dir, secure_directory

logger = logging.getLogger(__name__)


class MetricType(str, Enum):
    COUNTER = "counter"
    GAUGE = "gauge"
    HISTOGRAM = "histogram"
    RATE = "rate"


@dataclass
class MetricValue:
    value: float
    timestamp: float = field(default_factory=time.time)
    metadata: dict[str, Any] = field(default_factory=dict)


class MetricsCollector:
    _instance: MetricsCollector | None = None

    def __init__(self, history_size: int = 1000, metrics_dir: str | Path | None = None):
        self._metrics: dict[str, list[MetricValue]] = {}
        self._timings: dict[str, list[float]] = {}
        self._history_size = history_size
        self._metrics_dir = Path(metrics_dir if metrics_dir is not None else get_metrics_dir())
        self._metrics_dir = secure_directory(self._metrics_dir)
        self._lock = threading.Lock()

    @classmethod
    def get_instance(cls) -> MetricsCollector:
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    @classmethod
    def reset_instance(cls) -> None:
        cls._instance = None

    def record(self, name: str, value: float, metadata: dict[str, Any] | None = None) -> None:
        if name not in self._metrics:
            self._metrics[name] = []
        self._metrics[name].append(MetricValue(value, metadata=metadata or {}))
        if len(self._metrics[name]) > self._history_size:
            self._metrics[name].pop(0)

    def record_value(self, name: str, value: float, unit: str = "", **kwargs) -> None:
        meta: dict[str, Any] = {}
        if unit:
            meta["unit"] = unit
        if kwargs:
            meta.update(kwargs)
        self.record(name, value, metadata=meta)

    def get_current(self, name: str) -> float | None:
        if name in self._metrics and self._metrics[name]:
            return self._metrics[name][-1].value
        return None

    def get_average(self, name: str, window_seconds: float = 60.0) -> float:
        if name not in self._metrics:
            return 0.0
        now = time.time()
        values = [m.value for m in self._metrics[name] if now - m.timestamp <= window_seconds]
        return sum(values) / len(values) if values else 0.0

    def get_all_metrics(self) -> dict[str, Any]:
        return {name: (self._metrics[name][-1].value if self._metrics[name] else None)
                for name in self._metrics}

    def record_finding(self, severity: str, confidence: float) -> None:
        with self._lock:
            self._findings_count = getattr(self, '_findings_count', 0) + 1
        logger.debug("Finding recorded: severity=%s, confidence=%s", severity, confidence)

    def record_timing(self, name: str, duration: float) -> None:
        if name not in self._timings:
            self._timings[name] = []
        self._timings[name].append(duration)

    def summary(self) -> dict[str, Any]:
        counts: dict[str, float] = {}
        for metric_name, metric_values in self._metrics.items():
            counts[metric_name] = sum(v.value for v in metric_values)

        timings: dict[str, dict[str, float]] = {}
        for timing_name, timing_values in self._timings.items():
            timings[timing_name] = {
                "count": float(len(timing_values)),
                "avg": sum(timing_values) / len(timing_values) if timing_values else 0.0,
                "min": min(timing_values) if timing_values else 0.0,
                "max": max(timing_values) if timing_values else 0.0,
            }

        return {
            "total_entries": len(self._metrics),
            "counts": counts,
            "timings": timings,
        }

    def save(self, filename: str) -> None:
        path = self._metrics_dir / filename
        path.write_text(json.dumps({
            "summary": self.summary(),
            "metrics": {k: [{"value": v.value, "ts": v.timestamp, "meta": v.metadata} for v in vs]
                        for k, vs in self._metrics.items()},
        }, indent=2))
        try:
            path.chmod(0o600)
        except OSError:
            pass

    def clear(self) -> None:
        self._metrics.clear()
        self._timings.clear()
