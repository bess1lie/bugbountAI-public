from __future__ import annotations

import json
import logging
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from framework.paths import get_metrics_dir, secure_directory

logger = logging.getLogger(__name__)


@dataclass
class PromptMetric:
    prompt_id: str
    action: str
    duration_ms: float
    success: bool
    cached: bool = False
    variables_count: int = 0
    output_length: int = 0
    timestamp: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "prompt_id": self.prompt_id,
            "action": self.action,
            "duration_ms": self.duration_ms,
            "success": self.success,
            "cached": self.cached,
            "variables_count": self.variables_count,
            "output_length": self.output_length,
            "timestamp": self.timestamp,
        }


class PromptMetrics:
    _instance: PromptMetrics | None = None

    def __init__(self, metrics_dir: str | Path | None = None):
        self._metrics_dir = Path(metrics_dir if metrics_dir is not None else get_metrics_dir() / "prompts")
        self._metrics_dir = secure_directory(self._metrics_dir)
        self._metrics: list[PromptMetric] = []
        self._aggregates: dict[str, dict[str, Any]] = defaultdict(
            lambda: {
                "total_calls": 0,
                "cache_hits": 0,
                "cache_misses": 0,
                "errors": 0,
                "total_duration_ms": 0.0,
                "min_duration_ms": float("inf"),
                "max_duration_ms": 0.0,
                "total_output_length": 0,
            }
        )
        PromptMetrics._instance = self

    @classmethod
    def get_instance(cls) -> PromptMetrics:
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    @classmethod
    def reset_instance(cls) -> None:
        cls._instance = None

    def _record_to_collector(self, name: str, value: float, unit: str = "ms", **tags: str) -> None:
        try:
            from framework.metrics.collector import MetricsCollector as MetricCollector
            collector = MetricCollector.get_instance()
            collector.record(name, value, metadata=tags)
        except Exception:
            pass

    def record_render(
        self,
        prompt_id: str,
        duration_ms: float,
        success: bool,
        cached: bool = False,
        variables_count: int = 0,
        output_length: int = 0,
    ) -> None:
        from datetime import datetime, timezone
        metric = PromptMetric(
            prompt_id=prompt_id,
            action="render",
            duration_ms=duration_ms,
            success=success,
            cached=cached,
            variables_count=variables_count,
            output_length=output_length,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )
        self._metrics.append(metric)
        self._update_aggregate(prompt_id, metric)
        self._record_to_collector(
            "prompt.render.duration", duration_ms,
            prompt_id=prompt_id, cached=str(cached), success=str(success),
        )
        logger.debug(
            "PromptMetric: render %s in %.2fms (cached=%s, success=%s)",
            prompt_id, duration_ms, cached, success,
        )

    def record_load(self, prompt_id: str, duration_ms: float, success: bool) -> None:
        from datetime import datetime, timezone
        metric = PromptMetric(
            prompt_id=prompt_id,
            action="load",
            duration_ms=duration_ms,
            success=success,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )
        self._metrics.append(metric)
        self._record_to_collector(
            "prompt.load.duration", duration_ms,
            prompt_id=prompt_id, success=str(success),
        )
        logger.debug("PromptMetric: load %s in %.2fms", prompt_id, duration_ms)

    def record_lookup(self, prompt_id: str, duration_ms: float) -> None:
        from datetime import datetime, timezone
        metric = PromptMetric(
            prompt_id=prompt_id,
            action="lookup",
            duration_ms=duration_ms,
            success=True,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )
        self._metrics.append(metric)
        self._record_to_collector("prompt.lookup.duration", duration_ms, prompt_id=prompt_id)

    def _update_aggregate(self, prompt_id: str, metric: PromptMetric) -> None:
        agg = self._aggregates[prompt_id]
        agg["total_calls"] += 1
        if metric.cached:
            agg["cache_hits"] += 1
        else:
            agg["cache_misses"] += 1
        if not metric.success:
            agg["errors"] += 1
        agg["total_duration_ms"] += metric.duration_ms
        agg["min_duration_ms"] = min(agg["min_duration_ms"], metric.duration_ms)
        agg["max_duration_ms"] = max(agg["max_duration_ms"], metric.duration_ms)
        agg["total_output_length"] += metric.output_length

    def get_prompt_stats(self, prompt_id: str) -> dict[str, Any]:
        agg = self._aggregates.get(prompt_id)
        if not agg or agg["total_calls"] == 0:
            return {"prompt_id": prompt_id, "total_calls": 0}

        total = agg["total_calls"]
        avg_duration = agg["total_duration_ms"] / total if total > 0 else 0.0
        cache_hit_rate = (agg["cache_hits"] / total * 100) if total > 0 else 0.0
        avg_output = agg["total_output_length"] / total if total > 0 else 0.0

        return {
            "prompt_id": prompt_id,
            "total_calls": total,
            "cache_hits": agg["cache_hits"],
            "cache_misses": agg["cache_misses"],
            "cache_hit_rate_percent": round(cache_hit_rate, 2),
            "errors": agg["errors"],
            "avg_duration_ms": round(avg_duration, 4),
            "min_duration_ms": round(agg["min_duration_ms"], 4) if agg["min_duration_ms"] != float("inf") else 0.0,
            "max_duration_ms": round(agg["max_duration_ms"], 4),
            "avg_output_length": round(avg_output, 1),
        }

    def summary(self) -> dict[str, Any]:
        all_stats = {pid: self.get_prompt_stats(pid) for pid in self._aggregates}
        total_calls = sum(s.get("total_calls", 0) for s in all_stats.values())
        total_hits = sum(s.get("cache_hits", 0) for s in all_stats.values())
        total_errors = sum(s.get("errors", 0) for s in all_stats.values())

        return {
            "total_metrics": len(self._metrics),
            "unique_prompts": len(self._aggregates),
            "total_calls": total_calls,
            "total_cache_hits": total_hits,
            "total_errors": total_errors,
            "overall_cache_hit_rate_percent": round(
                (total_hits / total_calls * 100) if total_calls > 0 else 0.0, 2
            ),
            "per_prompt": all_stats,
        }

    def save(self, filename: str = "prompt_metrics.json") -> None:
        fpath = self._metrics_dir / filename
        data = {
            "summary": self.summary(),
            "metrics": [m.to_dict() for m in self._metrics[-1000:]],
        }
        fpath.write_text(json.dumps(data, indent=2, ensure_ascii=False))
        try:
            fpath.chmod(0o600)
        except OSError:
            pass
        logger.info("PromptMetrics saved to %s", fpath)

    def clear(self) -> None:
        self._metrics.clear()
        self._aggregates.clear()

    def get_recent(self, limit: int = 100) -> list[dict[str, Any]]:
        return [m.to_dict() for m in self._metrics[-limit:]]
