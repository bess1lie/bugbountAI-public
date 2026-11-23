from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from typing import Any

from framework.core.adapter_base import Adapter
from framework.metrics.collector import MetricsCollector as MetricCollector

logger = logging.getLogger(__name__)


@dataclass
class ScheduledVulnResult:
    adapter_name: str
    target: str
    success: bool
    data: list[dict[str, Any]] = field(default_factory=list)
    error: str = ""
    duration_seconds: float = 0.0


@dataclass
class VulnSchedulerMetrics:
    sequential_time: float = 0.0
    parallel_time: float = 0.0
    speedup: float = 0.0
    total_tasks: int = 0
    succeeded: int = 0
    failed: int = 0


@dataclass
class VulnSchedulerResult:
    results: list[ScheduledVulnResult] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    metrics: VulnSchedulerMetrics = field(default_factory=VulnSchedulerMetrics)

    def get_all_findings(self) -> list[dict[str, Any]]:
        return self.findings

    def get_stats(self) -> dict[str, Any]:
        return {
            "total_tasks": self.metrics.total_tasks,
            "succeeded": self.metrics.succeeded,
            "failed": self.metrics.failed,
            "sequential_time": round(self.metrics.sequential_time, 4),
            "parallel_time": round(self.metrics.parallel_time, 4),
            "speedup": round(self.metrics.speedup, 2),
        }


class VulnScheduler:
    def __init__(self, max_concurrency: int = 5):
        self._semaphore = asyncio.Semaphore(max_concurrency)
        self._max_concurrency = max_concurrency
        self._metrics_collector = MetricCollector.get_instance()

    async def _run_single(
        self,
        adapter: Adapter,
        target: str,
        timeout: int = 30,
    ) -> ScheduledVulnResult:
        adapter_name = getattr(adapter, "tool_name", adapter.capability_id)
        start = time.monotonic()
        try:
            sync_result = await asyncio.to_thread(adapter.run, target, timeout=timeout)
            elapsed = time.monotonic() - start
            if sync_result.success:
                for item in sync_result.data:
                    item.setdefault("target_url", target)
                    item.setdefault("adapter", adapter_name)
                    item.setdefault("duration_seconds", sync_result.duration_seconds)
                return ScheduledVulnResult(
                    adapter_name=adapter_name,
                    target=target,
                    success=True,
                    data=sync_result.data,
                    duration_seconds=elapsed,
                )
            return ScheduledVulnResult(
                adapter_name=adapter_name,
                target=target,
                success=False,
                error=sync_result.error or "Unknown adapter error",
                duration_seconds=elapsed,
            )
        except Exception as e:
            elapsed = time.monotonic() - start
            return ScheduledVulnResult(
                adapter_name=adapter_name,
                target=target,
                success=False,
                error=str(e),
                duration_seconds=elapsed,
            )

    async def _run_with_semaphore(
        self,
        adapter: Adapter,
        target: str,
        timeout: int = 30,
    ) -> ScheduledVulnResult:
        async with self._semaphore:
            return await self._run_single(adapter, target, timeout)

    async def run_all_async(
        self,
        adapters: list[Adapter],
        targets: list[str],
        timeout_overrides: dict[str, int] | None = None,
    ) -> VulnSchedulerResult:
        if timeout_overrides is None:
            timeout_overrides = {}

        tasks: list[asyncio.Task[ScheduledVulnResult]] = []
        for adapter in adapters:
            adapter_name = getattr(adapter, "tool_name", adapter.capability_id)
            base_timeout = timeout_overrides.get(adapter_name, 30)
            for target in targets[:5]:
                task = asyncio.create_task(
                    self._run_with_semaphore(adapter, target, timeout=base_timeout)
                )
                tasks.append(task)

        all_results: list[ScheduledVulnResult] = []
        for coro in asyncio.as_completed(tasks):
            try:
                result = await coro
                all_results.append(result)
            except Exception as e:
                logger.error("Unexpected scheduler error: %s", e)

        return self._finalize_results(all_results)

    def run_all(
        self,
        adapters: list[Adapter],
        targets: list[str],
        timeout_overrides: dict[str, int] | None = None,
    ) -> VulnSchedulerResult:
        return asyncio.run(self.run_all_async(adapters, targets, timeout_overrides))

    def run_sequentially(
        self,
        adapters: list[Adapter],
        targets: list[str],
        timeout_overrides: dict[str, int] | None = None,
    ) -> VulnSchedulerResult:
        if timeout_overrides is None:
            timeout_overrides = {}

        all_results: list[ScheduledVulnResult] = []
        for adapter in adapters:
            adapter_name = getattr(adapter, "tool_name", adapter.capability_id)
            base_timeout = timeout_overrides.get(adapter_name, 30)
            for target in targets[:5]:
                try:
                    start = time.monotonic()
                    sync_result = adapter.run(target, timeout=base_timeout)
                    elapsed = time.monotonic() - start
                    if sync_result.success:
                        for item in sync_result.data:
                            item.setdefault("target_url", target)
                            item.setdefault("adapter", adapter_name)
                            item.setdefault("duration_seconds", sync_result.duration_seconds)
                        all_results.append(ScheduledVulnResult(
                            adapter_name=adapter_name,
                            target=target,
                            success=True,
                            data=sync_result.data,
                            duration_seconds=elapsed,
                        ))
                    else:
                        all_results.append(ScheduledVulnResult(
                            adapter_name=adapter_name,
                            target=target,
                            success=False,
                            error=sync_result.error or "Unknown adapter error",
                            duration_seconds=elapsed,
                        ))
                except Exception as e:
                    all_results.append(ScheduledVulnResult(
                        adapter_name=adapter_name,
                        target=target,
                        success=False,
                        error=str(e),
                    ))

        return self._finalize_results(all_results)

    async def compare_async(
        self,
        adapters: list[Adapter],
        targets: list[str],
        timeout_overrides: dict[str, int] | None = None,
    ) -> VulnSchedulerResult:
        seq_result = self.run_sequentially(adapters, targets, timeout_overrides)
        par_result = await self.run_all_async(adapters, targets, timeout_overrides)

        par_result.metrics.sequential_time = seq_result.metrics.parallel_time
        par_result.metrics.parallel_time = par_result.metrics.parallel_time
        if par_result.metrics.parallel_time > 0:
            par_result.metrics.speedup = (
                seq_result.metrics.parallel_time / par_result.metrics.parallel_time
            )

        self._record_metrics(par_result.metrics)
        return par_result

    def compare(
        self,
        adapters: list[Adapter],
        targets: list[str],
        timeout_overrides: dict[str, int] | None = None,
    ) -> VulnSchedulerResult:
        return asyncio.run(self.compare_async(adapters, targets, timeout_overrides))

    def _finalize_results(
        self,
        all_results: list[ScheduledVulnResult],
    ) -> VulnSchedulerResult:
        findings: list[dict[str, Any]] = []
        succeeded = 0
        failed = 0
        total_time = 0.0

        for r in all_results:
            total_time += r.duration_seconds
            if r.success:
                succeeded += 1
                findings.extend(r.data)
                for item in r.data:
                    self._metrics_collector.record_finding(
                        item.get("severity", "medium"),
                        item.get("confidence", 0.5),
                    )
            else:
                failed += 1
                logger.debug("Adapter %s on %s failed: %s", r.adapter_name, r.target, r.error)

        metrics = VulnSchedulerMetrics(
            parallel_time=total_time,
            total_tasks=len(all_results),
            succeeded=succeeded,
            failed=failed,
        )

        logger.info(
            "VulnScheduler: %d adapters, %d targets, %d succeeded, %d failed, %.2fs total",
            len({r.adapter_name for r in all_results}),
            len({r.target for r in all_results}),
            succeeded, failed, total_time,
        )
        return VulnSchedulerResult(results=all_results, findings=findings, metrics=metrics)

    def _record_metrics(self, metrics: VulnSchedulerMetrics) -> None:
        self._metrics_collector.record_value(
            "vuln_scheduler_sequential_time", round(metrics.sequential_time, 4), "seconds"
        )
        self._metrics_collector.record_value(
            "vuln_scheduler_parallel_time", round(metrics.parallel_time, 4), "seconds"
        )
        self._metrics_collector.record_value(
            "vuln_scheduler_speedup", round(metrics.speedup, 2), "ratio"
        )
        self._metrics_collector.record_value("vuln_scheduler_tasks", metrics.total_tasks)
        self._metrics_collector.record_value("vuln_scheduler_succeeded", metrics.succeeded)
        self._metrics_collector.record_value("vuln_scheduler_failed", metrics.failed)
