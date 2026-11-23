#!/usr/bin/env python3
"""
Smoke test for Telegram notification runtime.

Usage:
    python scripts/test_notification_smoke.py
    python scripts/test_notification_smoke.py --env .env

Requires TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID in environment or .env file.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from framework.paths import get_reports_dir
from framework.notifications import (
    BugFoundData,
    DiscoveryData,
    NotificationConfig,
    NotificationManager,
    ScanFinishedData,
    ScanStartedData,
    Severity,
    TelegramProvider,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("smoke_test")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Telegram notification smoke test")
    parser.add_argument("--env", type=str, default=None, help="Path to .env file")
    return parser.parse_args()


async def run_smoke_tests(config: NotificationConfig) -> int:
    failures = 0
    total = 0

    def check(name: str, result: bool) -> None:
        nonlocal total, failures
        total += 1
        status = "PASS" if result else "FAIL"
        if not result:
            failures += 1
        logger.info("[%s] %s", status, name)

    mgr = NotificationManager(config)
    telegram = TelegramProvider(config)
    mgr.add_provider(telegram)
    mgr.start()

    await asyncio.sleep(0.5)

    # 1. Health check
    logger.info("--- Health Check ---")
    stats = mgr.get_stats()
    logger.info("Stats: %s", stats)
    check("health_check", stats.get("enabled", False))


    # 2. Scan Started
    logger.info("--- Scan Started ---")
    check("scan_started", await mgr.notify_scan_started(ScanStartedData(
        target="smoke-test.example.com",
        program="smoke-test",
        start_time=datetime.now(),
        estimated_plan="quick scan",
    )))


    await asyncio.sleep(1)

    # 3. Bug Found (High)
    logger.info("--- Bug Found (High) ---")
    check("bug_found_high", await mgr.notify_bug_found(BugFoundData(
        target="smoke-test.example.com",
        program="smoke-test",
        severity=Severity.HIGH,
        confidence=0.85,
        finding_type="Reflected XSS",
        endpoint="/search",
        method="GET",
        status_code=200,
        evidence_summary="Reflected payload in response body",
        impact="Account takeover possible",
        cwe="CWE-79",
        owasp="A7:2017-XSS",
        cvss=6.1,
        runtime="python3.11",
        adapter="httpx",
        technology="FastAPI",
    )))

    await asyncio.sleep(1)

    # 4. Bug Found (Critical)
    logger.info("--- Bug Found (Critical) ---")
    check("bug_found_critical", await mgr.notify_bug_found(BugFoundData(
        target="smoke-test.example.com",
        program="smoke-test",
        severity=Severity.CRITICAL,
        confidence=0.95,
        finding_type="SQL Injection",
        endpoint="/api/users",
        method="POST",
        status_code=500,
        evidence_summary="Time-based SQL injection confirmed: 5s delay",
        impact="Full database read access",
        cwe="CWE-89",
        owasp="A1:2017-Injection",
        cvss=9.8,
        runtime="python3.11",
        adapter="ffuf",
        technology="PostgreSQL",
    )))

    await asyncio.sleep(1)

    # 5. Discovery
    logger.info("--- Discovery ---")
    check("discovery_endpoint", await mgr.notify_discovery(DiscoveryData(
        discovery_type="endpoint",
        target="smoke-test.example.com",
        details="/api/v2/admin",
        confidence=0.9,
    )))

    await asyncio.sleep(1)

    # 6. Checkpoint Created
    logger.info("--- Checkpoint ---")
    check("checkpoint", await mgr.notify_checkpoint_created(
        checkpoint_id="cp_smoke_001",
        target="smoke-test.example.com",
    ))

    await asyncio.sleep(1)

    # 7. Review Approved
    logger.info("--- Review Approved ---")
    check("review_approved", await mgr.notify_review_approved(
        finding_id="finding_smoke_001",
        finding_type="XSS",
        target="smoke-test.example.com",
        confidence=0.92,
    ))

    await asyncio.sleep(1)

    # 8. Report Generated
    logger.info("--- Report Generated ---")
    check("report_generated", await mgr.notify_report_generated(
        report_path=str(get_reports_dir() / "smoke-test-report.md"),
        target="smoke-test.example.com",
        findings_count=3,
        report_format="markdown",
    ))

    await asyncio.sleep(1)

    # 9. Pipeline Finished
    logger.info("--- Pipeline Finished ---")
    check("pipeline_finished", await mgr.notify_pipeline_finished(
        target="smoke-test.example.com",
        duration_seconds=45.2,
        tasks_executed=12,
        findings_found=3,
    ))

    await asyncio.sleep(1)

    # 10. Pipeline Failed
    logger.info("--- Pipeline Failed ---")
    check("pipeline_failed", await mgr.notify_pipeline_failed(
        pipeline_id="pipe_smoke_001",
        error="Subfinder rate limit exceeded",
        target="smoke-test.example.com",
    ))

    await asyncio.sleep(1)

    # 11. Recovery Complete
    logger.info("--- Recovery ---")
    check("recovery", await mgr.notify_recovery_complete(
        component="subfinder",
        status="recovered",
    ))

    await asyncio.sleep(1)

    # 12. Scan Finished
    logger.info("--- Scan Finished ---")
    check("scan_finished", await mgr.notify_scan_finished(ScanFinishedData(
        target="smoke-test.example.com",
        duration_seconds=120.0,
        executed_tasks=15,
        artifacts_collected=42,
        hypotheses_created=8,
        approved_findings=3,
        rejected_findings=1,
        reports_generated=1,
    )))

    await asyncio.sleep(1)

    # 13. Knowledge Base Updated
    logger.info("--- Knowledge Base ---")
    check("knowledge_base_updated", await mgr.notify_knowledge_base_updated(
        entry_type="cwe_mapping",
        entry_id="CWE-79",
    ))

    await asyncio.sleep(1)

    # 14. High Confidence Finding
    logger.info("--- High Confidence Finding ---")
    check("high_confidence_finding", await mgr.notify_high_confidence_finding(
        finding_id="finding_smoke_002",
        finding_type="RCE",
        target="smoke-test.example.com",
        confidence=0.97,
        endpoint="/api/exec",
    ))

    await asyncio.sleep(1)

    # 15. Critical Finding
    logger.info("--- Critical Finding ---")
    check("critical_finding", await mgr.notify_critical_finding(
        finding_id="finding_smoke_003",
        finding_type="Remote Code Execution",
        target="smoke-test.example.com",
        cvss=10.0,
        impact="Full server compromise",
    ))

    await asyncio.sleep(1)

    # ====== Summary ======
    mgr.stop()

    logger.info("=" * 50)
    logger.info("SMOKE TEST RESULTS")
    logger.info("=" * 50)
    logger.info("Total:  %d", total)
    logger.info("Passed: %d", total - failures)
    logger.info("Failed: %d", failures)

    if failures > 0:
        logger.error("Smoke test FAILED")
    else:
        logger.info("Smoke test PASSED")

    return failures


async def main() -> int:
    args = parse_args()

    config = NotificationConfig.from_env(args.env)
    if not config.is_valid():
        logger.warning("Telegram credentials not configured via environment or .env file")
        logger.warning("Set TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID")
        logger.warning("Running unit tests only (no actual delivery)")

    logger.info("Notification config: enabled=%s, valid=%s", config.enabled, config.is_valid())
    return await run_smoke_tests(config)


if __name__ == "__main__":
    exit_code = asyncio.run(main())
    sys.exit(exit_code)
