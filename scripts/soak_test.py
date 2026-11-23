#!/usr/bin/env python3
"""Soak test: continuous pipeline execution with full telemetry.

Usage:
    python scripts/soak_test.py --target example.com --duration 8h
    python scripts/soak_test.py --target example.com --duration 24h --output soak_telemetry.json
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from framework.paths import get_data_path, get_metrics_dir

logger = logging.getLogger("soak_test")
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S",
)


def _rss_mb() -> float:
    try:
        import psutil
        return psutil.Process().memory_info().rss / (1024 * 1024)
    except Exception:
        return 0.0


def _cpu_pct() -> float:
    try:
        import psutil
        return psutil.Process().cpu_percent(interval=0.1)
    except Exception:
        return 0.0


def _thread_count() -> int:
    try:
        import psutil
        return psutil.Process().num_threads()
    except Exception:
        return 0


def parse_duration(s: str) -> float:
    s = s.strip().lower()
    if s.endswith("h"):
        return float(s[:-1]) * 3600
    if s.endswith("m"):
        return float(s[:-1]) * 60
    if s.endswith("s"):
        return float(s[:-1])
    return float(s)


class SoakTelemetry:
    def __init__(self, output_path: str) -> None:
        self.output_path = Path(output_path)
        self.records: list[dict[str, Any]] = []
        self.start_time = time.time()
        self._flush_interval = 30
        self._last_flush = time.time()

    def record(self, pipe: Any, cycle_result: dict[str, Any], exceptions: list[dict]) -> None:
        now = time.time()
        hsum = pipe.hg.get_hypotheses_summary() if pipe.hg and hasattr(pipe.hg, "get_hypotheses_summary") else {}
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "elapsed_seconds": round(now - self.start_time, 1),
            "cycle": pipe.pstate.cycle_count,
            "status": pipe.pstate.status.value if hasattr(pipe.pstate.status, "value") else str(pipe.pstate.status),
            "graph": pipe.attack_graph.summary(),
            "hypotheses": dict(hsum),
            "queue": {
                "recon": getattr(pipe.pstate, "queue_recon", 0),
                "in_scope": getattr(pipe.pstate, "queue_in_scope", 0),
                "out_of_scope": getattr(pipe.pstate, "queue_out_of_scope", 0),
            },
            "memory": {"rss_mb": round(_rss_mb(), 1), "cpu_pct": round(_cpu_pct(), 1)},
            "threads": _thread_count(),
            "exceptions": len(exceptions),
            "exceptions_detail": exceptions[-10:] if exceptions else [],
            "profile": pipe.profiler.report() if hasattr(pipe, "profiler") else {},
        }
        self.records.append(entry)

        if now - self._last_flush >= self._flush_interval:
            self.flush()

    def flush(self) -> None:
        self.output_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.output_path, "w") as f:
            json.dump(self.records, f, indent=2, default=str)
        self._last_flush = time.time()

    def summary(self) -> dict[str, Any]:
        if not self.records:
            return {}
        cycles = [r["cycle"] for r in self.records if r["cycle"] > 0]
        rss = [r["memory"]["rss_mb"] for r in self.records if r["memory"]["rss_mb"] > 0]
        cpu = [r["memory"]["cpu_pct"] for r in self.records if r["memory"]["cpu_pct"] > 0]
        graph_sizes = [r["graph"]["nodes"] for r in self.records if "graph" in r]
        hyps = [r["hypotheses"].get("total", 0) for r in self.records if "hypotheses" in r]
        exc = sum(r["exceptions"] for r in self.records)
        return {
            "total_cycles": len(cycles),
            "total_elapsed_seconds": self.records[-1]["elapsed_seconds"] if self.records else 0,
            "cycles_per_minute": round(len(cycles) / (self.records[-1]["elapsed_seconds"] / 60), 1) if self.records else 0,
            "rss_mb": {"min": round(min(rss), 1) if rss else 0, "max": round(max(rss), 1) if rss else 0, "avg": round(sum(rss) / len(rss), 1) if rss else 0},
            "cpu_pct": {"min": round(min(cpu), 1) if cpu else 0, "max": round(max(cpu), 1) if cpu else 0, "avg": round(sum(cpu) / len(cpu), 1) if cpu else 0},
            "graph_nodes": {"min": min(graph_sizes) if graph_sizes else 0, "max": max(graph_sizes) if graph_sizes else 0, "avg": round(sum(graph_sizes) / len(graph_sizes), 1) if graph_sizes else 0},
            "hypotheses": {"min": min(hyps) if hyps else 0, "max": max(hyps) if hyps else 0, "avg": round(sum(hyps) / len(hyps), 1) if hyps else 0},
            "total_exceptions": exc,
            "last_profile": self.records[-1].get("profile", {}) if self.records else {},
        }


async def run_soak(target: str, duration_seconds: float, output_path: str) -> int:
    from framework.state_manager.manager import StateManager
    from framework.target_manager.manager import TargetManager
    from framework.target_manager.models import Target, TargetMetadata
    from framework.decision_engine.engine import DecisionEngine
    from framework.planner.planner import Planner
    from framework.execution_engine import ExecutionEngine
    from framework.pipeline import PipelineOrchestrator
    from framework.governance.governance import Governance
    from framework.notifications.manager import NotificationManager

    state_dir = get_data_path("soak_test_state")
    state_dir.mkdir(parents=True, exist_ok=True)

    sm = StateManager(state_dir=str(state_dir))
    tm = TargetManager(sm)
    tm.add_target(Target(
        target_id=target,
        domain=target,
        base_url=f"https://{target}",
        program="soak_test",
        scope="All",
        metadata=TargetMetadata(discovery_source="soak_test"),
    ))

    de = DecisionEngine(sm, tm)
    planner = Planner(sm, tm)
    ee = ExecutionEngine()
    governance = Governance(sm)
    notif = NotificationManager(sm)

    pipe = PipelineOrchestrator(
        state_manager=sm,
        target_manager=tm,
        decision_engine=de,
        planner=planner,
        execution_engine=ee,
        governance=governance,
        notification_manager=notif,
        domain=target,
        checkpoint_interval=5,
    )

    telemetry = SoakTelemetry(output_path)
    exceptions: list[dict] = []
    deadline = time.time() + duration_seconds
    cycle_count = 0
    start_time = time.time()

    logger.info("Soak test: target=%s duration=%.1fh output=%s", target, duration_seconds / 3600, output_path)
    logger.info("Env: VULN_MAX_WORKERS=%s VULN_MAX_TARGETS=%s",
                os.environ.get("VULN_MAX_WORKERS", "4"),
                os.environ.get("VULN_MAX_TARGETS", "5"))

    while time.time() < deadline:
        try:
            cycle_start = time.monotonic()
            result = await pipe.run_cycle()
            cycle_elapsed = time.monotonic() - cycle_start
            cycle_count += 1

            telemetry.record(pipe, result, exceptions)

            if cycle_count % 10 == 0:
                elapsed = time.time() - start_time
                remaining = deadline - time.time()
                logger.info(
                    "Soak progress: cycle=%d elapsed=%.1fh remaining=%.1fh graph=%d hypotheses=%d rss=%.1fMB cycle_time=%.1fs",
                    cycle_count, elapsed / 3600, remaining / 3600,
                    len(pipe.attack_graph.nodes),
                    len(getattr(pipe.hg, "_hypothesis_state", {}).get("_hg_hypotheses", {})),
                    _rss_mb(),
                    cycle_elapsed,
                )

        except KeyboardInterrupt:
            logger.info("Soak: interrupted by SIGINT")
            break
        except Exception as e:
            logger.error("Soak: cycle %d failed: %s", cycle_count, e, exc_info=True)
            exceptions.append({
                "cycle": cycle_count,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "error": str(e),
            })

    telemetry.flush()
    summary = telemetry.summary()

    logger.info("=" * 60)
    logger.info("Soak Test Results:")
    logger.info("  Duration: %.1f hours", duration_seconds / 3600)
    logger.info("  Cycles: %d", summary.get("total_cycles", 0))
    logger.info("  Rate: %.1f cycles/min", summary.get("cycles_per_minute", 0))
    logger.info("  Exceptions: %d", summary.get("total_exceptions", 0))
    logger.info("  RAM: avg=%.1fMB min=%.1fMB max=%.1fMB",
                summary.get("rss_mb", {}).get("avg", 0),
                summary.get("rss_mb", {}).get("min", 0),
                summary.get("rss_mb", {}).get("max", 0))
    logger.info("  Graph nodes: avg=%.1f min=%d max=%d",
                summary.get("graph_nodes", {}).get("avg", 0),
                summary.get("graph_nodes", {}).get("min", 0),
                summary.get("graph_nodes", {}).get("max", 0))
    logger.info("  Hypotheses: avg=%.1f min=%d max=%d",
                summary.get("hypotheses", {}).get("avg", 0),
                summary.get("hypotheses", {}).get("min", 0),
                summary.get("hypotheses", {}).get("max", 0))
    logger.info("  Telemetry written to %s", output_path)
    logger.info("=" * 60)

    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Soak test for pipeline")
    parser.add_argument("--target", required=True, help="Target domain")
    parser.add_argument("--duration", default="8h", help="Duration (e.g. 8h, 24h, 30m)")
    parser.add_argument("--output", default=str(get_metrics_dir() / "soak_telemetry.json"), help="Output telemetry file")
    args = parser.parse_args()

    duration = parse_duration(args.duration)

    import asyncio
    return asyncio.run(run_soak(args.target, duration, args.output))


if __name__ == "__main__":
    sys.exit(main())
