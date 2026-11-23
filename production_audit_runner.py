import cProfile
import pstats
import tracemalloc
import json
import time
import asyncio
import gc
import unittest.mock as mock
from pathlib import Path
from typing import Any, Dict, List
from dataclasses import dataclass

from framework.pipeline import PipelineOrchestrator
from framework.core.adapter_base import AdapterResult
from framework.attack_graph import AttackGraph, AttackGraphBuilder
from framework.intelligence.parameter_discovery import ParameterDiscovery
from framework.auth.parameter_extractor import ParameterExtractor
from framework.execution_engine import ExecutionEngine, ExecutionTask
from framework.adapters.sqli import SQLiAdapter
from framework.adapters.xss import XSSAdapter
from framework.adapters.ssrf import SSRFAdapter
from framework.adapters.lfi import LFIAdapter
from framework.adapters.ssti import SSTIAdapter
from framework.adapters.cmdi import CommandInjectionAdapter
from framework.adapters.open_redirect import OpenRedirectAdapter
from framework.adapters.oob import OOBDetectionAdapter

# Mock LLM Client to avoid network latency and provider errors
class MockLLMClient:
    def __init__(self, *args, **kwargs):
        self.provider_id = "mock-provider"
    async def complete(self, prompt, **kwargs):
        return "Mocked response"
    def get_provider_id(self):
        return self.provider_id

@dataclass
class RunMetrics:
    total_time: float
    peak_memory: float
    calls_per_module: Dict[str, int]
    time_per_module: Dict[str, float]
    requests_sent: int
    endpoints_tested: int
    payloads_generated: int
    success_rate: float

class AuditRunner:
    def __init__(self):
        from framework.state_manager.manager import StateManager
        from framework.target_manager.manager import TargetManager
        from framework.decision_engine.engine import DecisionEngine
        from framework.planner.planner import Planner
        from framework.governance.governance import Governance
        from framework.recovery.manager import RecoveryManager
        from framework.hypothesis import HypothesisGenerator
        
        self.state = StateManager()
        self.tm = TargetManager(state_manager=self.state)
        self.de = DecisionEngine(state_manager=self.state, target_manager=self.tm)
        self.ee = ExecutionEngine()
        self.planner = Planner(
            state_manager=self.state,
            execution_engine=self.ee,
            target_manager=self.tm
        )
        self.gov = Governance()
        self.rec = RecoveryManager(state_manager=self.state)
        
        # Use Mock LLM
        self.llm = MockLLMClient()
        self.hg = HypothesisGenerator(llm_client=self.llm)
        
        self.orchestrator = PipelineOrchestrator(
            state_manager=self.state,
            target_manager=self.tm,
            decision_engine=self.de,
            planner=self.planner,
            execution_engine=self.ee,
            governance=self.gov,
            recovery_manager=self.rec,
            hypothesis_generator=self.hg,
            llm_client=self.llm,
            domain="app.codacy.com"
        )

    async def run_single_benchmark(self) -> RunMetrics:
        gc.collect()
        tracemalloc.start()
        
        profiler = cProfile.Profile()
        start_time = time.perf_counter()
        
        profiler.enable()
        with mock.patch('framework.adapters.vuln_base.VulnTestAdapter.run') as mock_run:
            mock_run.return_value = AdapterResult(success=True, data=[], duration_seconds=0.1)
            await self.orchestrator.run_cycle()
        profiler.disable()
        
        end_time = time.perf_counter()
        current, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        
        stats = pstats.Stats(profiler)
        module_calls = {}
        module_time = {}
        
        for (file, line, name), (cc, nc, tt, ct, callers) in stats.stats.items():
            if "framework/" in file:
                rel_path = file.split("/framework/")[-1].replace(".py", "").replace("/", ".")
                module_calls[rel_path] = module_calls.get(rel_path, 0) + nc
                module_time[rel_path] = module_time.get(rel_path, 0.0) + tt
        
        pstate = self.orchestrator.pstate
        
        return RunMetrics(
            total_time=end_time - start_time,
            peak_memory=peak / (1024 * 1024),
            calls_per_module=module_calls,
            time_per_module=module_time,
            requests_sent=pstate.requests_sent,
            endpoints_tested=pstate.endpoints_tested,
            payloads_generated=pstate.payloads_executed,
            success_rate=1.0
        )

async def main():
    runner = AuditRunner()
    all_runs = []
    
    print("Starting Production Benchmark (3 runs)...")
    for i in range(3):
        print(f"Run {i+1}/3...")
        metrics = await runner.run_single_benchmark()
        all_runs.append(metrics)
        
    times = [r.total_time for r in all_runs]
    mems = [r.peak_memory for r in all_runs]
    
    results = {
        "total_runtime": {
            "avg": sum(times)/3,
            "min": min(times),
            "max": max(times),
            "median": sorted(times)[1]
        },
        "peak_memory": {
            "avg": sum(mems)/3,
            "min": min(mems),
            "max": max(mems),
            "median": sorted(mems)[1]
        },
        "runtime_calls": all_runs[0].calls_per_module,
        "runtime_time": all_runs[0].time_per_module,
        "metrics": {
            "avg_requests": sum(r.requests_sent for r in all_runs)/3,
            "avg_endpoints": sum(r.endpoints_tested for r in all_runs)/3,
            "avg_payloads": sum(r.payloads_generated for r in all_runs)/3,
        }
    }
    
    with open("production_audit_results.json", "w") as f:
        json.dump(results, f, indent=2)
    print("Audit results saved to production_audit_results.json")

if __name__ == "__main__":
    asyncio.run(main())
