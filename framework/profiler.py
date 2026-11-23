from __future__ import annotations

import logging
import time
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Iterator

logger = logging.getLogger(__name__)


@dataclass
class StageProfile:
    name: str
    call_count: int = 0
    total_ms: float = 0.0
    min_ms: float = float("inf")
    max_ms: float = 0.0
    last_ms: float = 0.0

    @property
    def avg_ms(self) -> float:
        return self.total_ms / self.call_count if self.call_count else 0.0

    def record(self, duration_ms: float) -> None:
        self.call_count += 1
        self.total_ms += duration_ms
        self.min_ms = min(self.min_ms, duration_ms)
        self.max_ms = max(self.max_ms, duration_ms)
        self.last_ms = duration_ms


@dataclass
class SnapshotProfile:
    nodes: int = 0
    edges: int = 0
    hypotheses: int = 0
    queue_size: int = 0
    rss_mb: float = 0.0
    thread_count: int = 0


class Profiler:
    def __init__(self) -> None:
        self.stages: dict[str, StageProfile] = {}
        self.snapshots: list[SnapshotProfile] = []
        self._start = time.monotonic()
        self._cycle_count = 0
        self._enabled = True

    @contextmanager
    def stage(self, name: str) -> Iterator[None]:
        if not self._enabled:
            yield
            return
        if name not in self.stages:
            self.stages[name] = StageProfile(name=name)
        t0 = time.perf_counter()
        try:
            yield
        finally:
            self.stages[name].record((time.perf_counter() - t0) * 1000)

    def snapshot(self, **kwargs: Any) -> None:
        self.snapshots.append(SnapshotProfile(**kwargs))
        self._cycle_count += 1

    @property
    def elapsed_seconds(self) -> float:
        return time.monotonic() - self._start

    def report(self) -> dict[str, Any]:
        rows = []
        total = sum(s.total_ms for s in self.stages.values())
        for name in sorted(self.stages, key=lambda n: self.stages[n].total_ms, reverse=True):
            s = self.stages[name]
            pct = (s.total_ms / total * 100) if total else 0.0
            rows.append({
                "stage": name,
                "calls": s.call_count,
                "total_ms": round(s.total_ms, 1),
                "avg_ms": round(s.avg_ms, 1),
                "min_ms": round(s.min_ms, 1) if s.min_ms != float("inf") else 0.0,
                "max_ms": round(s.max_ms, 1),
                "pct": round(pct, 1),
            })

        snapshot_avg: dict[str, float] = {}
        if self.snapshots:
            for field_name in ("nodes", "edges", "hypotheses", "queue_size", "rss_mb", "thread_count"):
                vals = [getattr(s, field_name) for s in self.snapshots if getattr(s, field_name, 0) > 0]
                if vals:
                    snapshot_avg[field_name] = round(sum(vals) / len(vals), 1)

        return {
            "elapsed_seconds": round(self.elapsed_seconds, 1),
            "cycles": self._cycle_count,
            "cycle_rate": round(self._cycle_count / self.elapsed_seconds, 3) if self.elapsed_seconds else 0.0,
            "stages": rows,
            "snapshot_averages": snapshot_avg,
        }

    def print_report(self) -> None:
        r = self.report()
        print(f"\n{'='*60}")
        print(f" Profiler Report  |  {r['elapsed_seconds']}s elapsed  |  {r['cycles']} cycles  |  {r['cycle_rate']}/s")
        print(f"{'='*60}")
        print(f"{'Stage':<35} {'Calls':>6} {'Total':>8} {'Avg':>8} {'Min':>8} {'Max':>8} {'%':>6}")
        print("-" * 85)
        for s in r["stages"]:
            print(f"{s['stage']:<35} {s['calls']:>6} {s['total_ms']:>8} {s['avg_ms']:>8} {s['min_ms']:>8} {s['max_ms']:>8} {s['pct']:>6}")
        if r["snapshot_averages"]:
            print("\nSnapshot averages:")
            for k, v in r["snapshot_averages"].items():
                print(f"  {k}: {v}")

    def clear(self) -> None:
        self.stages.clear()
        self.snapshots.clear()
        self._start = time.monotonic()
        self._cycle_count = 0
