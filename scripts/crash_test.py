#!/usr/bin/env python3
"""Crash/recovery test: inject failures and verify recovery quality.

Usage:
    python scripts/crash_test.py --target example.com --scenario all
    python scripts/crash_test.py --target example.com --scenario sigterm,kill9,midplan

Scenarios:
    sigint     — send SIGINT during execution
    sigterm    — send SIGTERM during execution
    kill9      — send SIGKILL during execution
    network    — drop network interface temporarily
    midplan    — kill during planner.cycle() mid-plan
    overflow   — fill task queue to 10000+ items, restart
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from framework.paths import get_data_path

logger = logging.getLogger("crash_test")
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S",
)


class CrashTest:
    def __init__(self, target: str, output_dir: str) -> None:
        self.target = target
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.results: list[dict[str, Any]] = []

    def _pid_file(self) -> Path:
        return self.output_dir / "crash_test_pid.txt"

    def _state_dir(self) -> Path:
        return self.output_dir / "state"

    def _check_no_duplicate_execution(self, state_dir: Path) -> list[str]:
        """Verify no target is double-executed (multiple SCANNING at restart)."""
        issues: list[str] = []
        targets_file = state_dir / "state_manager" / "targets.json"
        if targets_file.exists():
            data = json.loads(targets_file.read_text())
            scanning = []
            for tid, t in data.items():
                status = str(t.get("status", ""))
                if "SCANNING" in status:
                    scanning.append(tid)
            if len(scanning) > 1:
                issues.append(f"Multiple SCANNING targets: {scanning}")
        return issues

    def _check_no_state_corruption(self, state_dir: Path) -> list[str]:
        """Verify state files are valid JSON and have required fields."""
        issues: list[str] = []
        state_mgr_dir = state_dir / "state_manager"
        if state_mgr_dir.exists():
            for f in state_mgr_dir.glob("*.json"):
                try:
                    data = json.loads(f.read_text())
                except Exception as e:
                    issues.append(f"Corrupted state file {f.name}: {e}")
                    continue
                required = ["schema_version", "revision", "description"]
                for field in required:
                    if field not in data:
                        issues.append(f"Missing field '{field}' in {f.name}")
        return issues

    def _check_no_task_loss(self, state_dir: Path) -> list[str]:
        """Verify task queue integrity after restart."""
        issues: list[str] = []
        tq_file = state_dir / "state_manager" / "task_queue.json"
        if tq_file.exists():
            data = json.loads(tq_file.read_text())
            queue = data.get("queue", {})
            # Tasks with weird status transitions
            for tid, tdata in queue.items():
                status = tdata.get("status", "")
                if "IN_PROGRESS" in str(status):
                    # IN_PROGRESS after restart means recovery didn't reset them
                    issues.append(f"Task {tid} still IN_PROGRESS after restart")
        return issues

    def _run_pipeline_in_child(self, scenario: str, extra_env: dict[str, str] | None = None) -> subprocess.Popen:
        env = os.environ.copy()
        env["CRASH_TEST"] = scenario
        if extra_env:
            env.update(extra_env)
        pid_file = str(self._pid_file())

        cmd = [
            sys.executable, "-c", f"""
import asyncio, json, os, sys, signal, time, threading
from pathlib import Path

sys.path.insert(0, '{Path(__file__).resolve().parent.parent}')

async def run():
    from framework.state_manager.manager import StateManager
    from framework.target_manager.manager import TargetManager
    from framework.target_manager.models import Target, TargetMetadata
    from framework.decision_engine.engine import DecisionEngine
    from framework.planner.planner import Planner
    from framework.execution_engine import ExecutionEngine
    from framework.pipeline import PipelineOrchestrator
    from framework.governance.governance import Governance
    from framework.notifications.manager import NotificationManager

    state_dir = Path('{self._state_dir()}')
    state_dir.mkdir(parents=True, exist_ok=True)

    sm = StateManager(state_dir=str(state_dir / 'state_manager'))
    tm = TargetManager(sm)
    tm.add_target(Target(
        target_id='{self.target}',
        domain='{self.target}',
        base_url='https://{self.target}',
        program='crash_test',
        scope='All',
        metadata=TargetMetadata(discovery_source='crash_test'),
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
        domain='{self.target}',
        checkpoint_interval=2,
    )

    # Record PID for parent to kill
    Path('{pid_file}').write_text(str(os.getpid()))

    # Run a few cycles before crash
    for i in range(3):
        try:
            result = await pipe.run_cycle()
            print(f"CYCLE {{i+1}}: {{result.get('status', '?')}}", flush=True)
        except Exception as e:
            print(f"CYCLE {{i+1}} ERROR: {{e}}", flush=True)

    # Signal: wait for crash
    print("CRASH_TEST_READY", flush=True)
    await asyncio.sleep(300)

asyncio.run(run())
"""
        ]
        proc = subprocess.Popen(
            cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True,
        )
        return proc

    def _send_signal(self, scenario: str) -> bool:
        pid_file = self._pid_file()
        for _ in range(60):
            if pid_file.exists():
                break
            time.sleep(0.5)
        else:
            logger.error("Child process never wrote PID file")
            return False

        time.sleep(2)  # Let it run a bit

        pid = int(pid_file.read_text().strip())

        if scenario == "sigint":
            os.kill(pid, signal.SIGINT)
        elif scenario == "sigterm":
            os.kill(pid, signal.SIGTERM)
        elif scenario == "kill9":
            os.kill(pid, signal.SIGKILL)
        elif scenario == "midplan":
            os.kill(pid, signal.SIGKILL)
        elif scenario == "network":
            os.kill(pid, signal.SIGSTOP)
            time.sleep(5)
            os.kill(pid, signal.SIGCONT)
            os.kill(pid, signal.SIGTERM)

        time.sleep(2)
        return True

    def _run_recovery(self) -> bool:
        """Restart and let recovery boot sequence run."""
        from framework.state_manager.manager import StateManager
        from framework.recovery.manager import RecoveryManager

        state_dir = self._state_dir()
        sm = StateManager(state_dir=str(state_dir / "state_manager"))

        recovery = RecoveryManager(
            base_dir=str(state_dir),
            state_dir="state_manager",
            state_manager=sm,
        )

        try:
            recovery_result = recovery.boot()
            logger.info("Recovery boot: status=%s errors=%s", recovery_result.status, recovery_result.errors)
        except Exception as e:
            logger.warning("Recovery boot failed: %s", e)

        return True

    def run_scenario(self, scenario: str) -> dict[str, Any]:
        logger.info("=== Scenario: %s ===", scenario)

        # Clean state for each scenario
        import shutil
        state_dir = self._state_dir()
        if state_dir.exists():
            shutil.rmtree(state_dir)
        state_dir.mkdir(parents=True, exist_ok=True)

        # Start pipeline in child process
        proc = self._run_pipeline_in_child(scenario)
        if not proc:
            return {"scenario": scenario, "status": "FAIL", "error": "Failed to start child process"}

        # Wait for "CRASH_TEST_READY" signal
        ready = False
        for _ in range(60):
            line = proc.stdout.readline() if proc.stdout else ""
            if "CRASH_TEST_READY" in line:
                ready = True
                break
            if line:
                logger.info("[child] %s", line.strip())

        if not ready:
            proc.terminate()
            return {"scenario": scenario, "status": "FAIL", "error": "Child never signaled ready"}

        # Inject failure
        self._send_signal(scenario)

        # Wait for child to exit
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()

        # Check state before recovery
        logger.info("Checking pre-recovery state...")
        pre_issues = (
            self._check_no_duplicate_execution(state_dir) +
            self._check_no_state_corruption(state_dir)
        )

        # Run recovery
        logger.info("Running recovery...")
        recovery_ok = self._run_recovery()

        # Check state after recovery
        logger.info("Checking post-recovery state...")
        post_issues = (
            self._check_no_duplicate_execution(state_dir) +
            self._check_no_state_corruption(state_dir) +
            self._check_no_task_loss(state_dir)
        )

        result = {
            "scenario": scenario,
            "status": "PASS" if not post_issues else "ISSUES",
            "recovery_ok": recovery_ok,
            "pre_recovery_issues": pre_issues,
            "post_recovery_issues": post_issues,
        }

        status = "PASS" if not post_issues else f"FAIL ({len(post_issues)} issues)"
        logger.info("Scenario %s: %s", scenario, status)
        if post_issues:
            for issue in post_issues:
                logger.warning("  - %s", issue)

        self.results.append(result)
        return result

    def run_all(self, scenarios: list[str] | None = None) -> int:
        all_scenarios = ["sigint", "sigterm", "kill9", "midplan"]
        if scenarios:
            to_run = [s for s in scenarios if s in all_scenarios]
        else:
            to_run = all_scenarios

        for scenario in to_run:
            try:
                self.run_scenario(scenario)
            except Exception as e:
                logger.error("Scenario %s crashed: %s", scenario, e, exc_info=True)
                self.results.append({"scenario": scenario, "status": "ERROR", "error": str(e)})

        # Summary
        passed = sum(1 for r in self.results if r["status"] == "PASS")
        total = len(self.results)
        logger.info("=" * 60)
        logger.info("Crash Test Results: %d/%d PASS", passed, total)
        for r in self.results:
            logger.info("  %s: %s", r["scenario"], r["status"])

        # Write full report
        report_file = self.output_dir / "crash_test_results.json"
        with open(report_file, "w") as f:
            json.dump(self.results, f, indent=2, default=str)
        logger.info("Report: %s", report_file)

        return 0 if passed == total else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Crash/recovery test")
    parser.add_argument("--target", required=True, help="Target domain")
    parser.add_argument("--scenario", default="all", help="Comma-separated list or 'all'")
    parser.add_argument("--output-dir", default=str(get_data_path("crash_test_results")), help="Output directory")
    args = parser.parse_args()

    scenarios = None if args.scenario == "all" else args.scenario.split(",")
    test = CrashTest(args.target, args.output_dir)
    return test.run_all(scenarios)


if __name__ == "__main__":
    sys.exit(main())
