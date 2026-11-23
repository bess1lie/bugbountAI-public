from __future__ import annotations

import asyncio
import time
from typing import Any

from framework.scheduler import (
    VulnScheduler,
)
from framework.core.adapter_base import Adapter, AdapterResult

class MockAdapter(Adapter):
    def __init__(self, capability_id: str, tool_name: str, delay: float = 0.1, success: bool = True, error: str = ""):
        super().__init__()
        self.capability_id = capability_id
        self.tool_name = tool_name
        self.delay = delay
        self.success = success
        self.error = error

    def build_cmd(self, target: str, **kwargs: Any) -> list[str]:
        return ["echo", target]

    def run(self, target: str, timeout: int = 120, **kwargs: Any) -> AdapterResult:
        import time
        time.sleep(self.delay)
        if self.success:
            return AdapterResult(
                success=True,
                data=[{"vulnerable": True, "target_url": target, "severity": "high", "confidence": 0.9}],
                duration_seconds=self.delay
            )
        else:
            return AdapterResult(
                success=False,
                error=self.error,
                duration_seconds=self.delay
            )

def test_vuln_scheduler_concurrency():
    async def _test():
        # Use 2 workers, 4 tasks. Should take ~0.4s if 2 are running in parallel.
        # (2 tasks per batch * 2 batches * 0.2s = 0.4s)
        scheduler = VulnScheduler(max_concurrency=2)
        adapters = [
            MockAdapter("a1", "tool1", delay=0.2),
            MockAdapter("a2", "tool2", delay=0.2),
            MockAdapter("a3", "tool3", delay=0.2),
            MockAdapter("a4", "tool4", delay=0.2),
        ]
        targets = ["http://t1", "http://t2"]
        
        start = time.monotonic()
        result = await scheduler.run_all_async(adapters, targets)
        elapsed = time.monotonic() - start
        
        assert len(result.results) == 8
        assert len(result.findings) == 8
        # Parallel with 2 workers: 8 tasks / 2 workers * 0.2s = 0.8s max.
        # If it was sequential it would be 8 * 0.2 = 1.6s.
        assert elapsed < 1.5
    asyncio.run(_test())

def test_vuln_scheduler_failure_isolation():
    async def _test():
        scheduler = VulnScheduler(max_concurrency=2)
        adapters = [
            MockAdapter("a1", "tool1", delay=0.1, success=True),
            MockAdapter("a2", "tool2", delay=0.1, success=False, error="Boom!"),
            MockAdapter("a3", "tool3", delay=0.1, success=True),
        ]
        targets = ["http://t1"]
        
        result = await scheduler.run_all_async(adapters, targets)
        
        assert len(result.results) == 3
        successes = [r for r in result.results if r.success]
        failures = [r for r in result.results if not r.success]
        
        assert len(successes) == 2
        assert len(failures) == 1
        assert failures[0].error == "Boom!"
    asyncio.run(_test())

def test_vuln_scheduler_performance_metrics():
    async def _test():
        scheduler = VulnScheduler(max_concurrency=2)
        adapters = [
            MockAdapter("a1", "tool1", delay=0.1),
            MockAdapter("a2", "tool2", delay=0.1),
        ]
        targets = ["http://t1", "http://t2"]
        
        result = await scheduler.compare_async(adapters, targets)
        
        assert result.metrics.total_tasks == 4
        assert result.metrics.succeeded == 4
        assert result.metrics.sequential_time > 0
        assert result.metrics.parallel_time > 0
        assert result.metrics.speedup >= 0.9
    asyncio.run(_test())

def test_vuln_scheduler_empty_inputs():
    async def _test():
        scheduler = VulnScheduler()
        
        res1 = await scheduler.run_all_async([], ["t1"])
        assert len(res1.results) == 0
        
        res2 = await scheduler.run_all_async([MockAdapter("a1", "t1")], [])
        assert len(res2.results) == 0
    asyncio.run(_test())
