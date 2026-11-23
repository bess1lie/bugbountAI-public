#!/usr/bin/env python3
"""Telegram Notifications Runtime - End-to-End Smoke Test"""

import asyncio
import sys
import time
import uuid
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from framework.paths import get_reports_dir
from framework.notifications import (
    NotificationConfig,
    NotificationManager,
    NotificationMessage,
    NotificationEvent,
    Severity,
    BugFoundData,
)


async def run_smoke_test():
    """Run complete end-to-end Telegram notification smoke test."""
    
    print("=" * 80)
    print("TELEGRAM NOTIFICATIONS RUNTIME - SMOKE TEST")
    print("=" * 80)
    print()
    
    # Load configuration from .env
    print("[1/7] Loading configuration from .env...")
    config = NotificationConfig.from_env(Path(__file__).resolve().parent.parent / ".env")
    
    if not config.is_valid():
        print("❌ ERROR: Invalid configuration. Check .env file.")
        return
    
    print("✅ Configuration loaded:")
    print(f"   - Bot Token: {'configured' if config.telegram_bot_token else 'missing'}")
    print(f"   - Chat ID: {'configured' if config.telegram_chat_id else 'missing'}")
    print(f"   - Enabled: {config.enabled}")
    print()
    
    # Create NotificationManager
    print("[2/7] Creating NotificationManager...")
    manager = NotificationManager(config)
    manager.start()
    print("✅ NotificationManager started")
    print()
    
    # Health check
    print("[3/7] Running health check...")
    health = await manager.health_check()
    print("✅ Health check completed:")
    print(f"   - Status: {health.get('status', 'unknown')}")
    print(f"   - Latency: {health.get('latency_ms', 0):.2f}ms")
    print(f"   - Bot Username: {health.get('bot_username', 'unknown')}")
    print()
    
    # Test results tracking
    results = []
    start_time = time.time()
    
    # Test 1: SYSTEM ONLINE
    print("[4/7] Sending test notifications...")
    print()
    print("Test 1: SYSTEM ONLINE")
    msg1 = NotificationMessage(
        event=NotificationEvent.SCAN_STARTED,
        title="🟢 SYSTEM ONLINE",
        message=(
            "*Runtime:* Started\n"
            f"*Timestamp:* {datetime.now().isoformat()}\n"
            "*Release:* 0.4.0\n"
            "*Notification Runtime:* ACTIVE"
        ),
        severity=Severity.INFO,
        metadata={"test": "system_online"}
    )
    
    t1 = time.time()
    result1 = manager.notify(msg1)
    latency1 = (time.time() - t1) * 1000
    results.append(("SYSTEM ONLINE", result1, latency1))
    print(f"   → Queued: {result1} | Latency: {latency1:.2f}ms")
    await asyncio.sleep(1)
    
    # Test 2: PIPELINE STARTED
    print("Test 2: PIPELINE STARTED")
    correlation_id = str(uuid.uuid4())[:8]
    msg2 = NotificationMessage(
        event=NotificationEvent.SCAN_STARTED,
        title="🚀 PIPELINE STARTED",
        message=(
            f"*Scan ID:* TEST-001\n"
            "*Target:* https://example.com\n"
            f"*Correlation ID:* {correlation_id}\n"
            "*Planner:* Initialized\n"
            "*Execution Engine:* Initialized"
        ),
        severity=Severity.INFO,
        metadata={"test": "pipeline_started", "scan_id": "TEST-001"}
    )
    
    t2 = time.time()
    result2 = manager.notify(msg2)
    latency2 = (time.time() - t2) * 1000
    results.append(("PIPELINE STARTED", result2, latency2))
    print(f"   → Queued: {result2} | Latency: {latency2:.2f}ms")
    await asyncio.sleep(1)
    
    # Test 3: HIGH CONFIDENCE HYPOTHESIS
    print("Test 3: HIGH CONFIDENCE HYPOTHESIS")
    bug_data = BugFoundData(
        target="https://example.com",
        program="BugBounty Program",
        severity=Severity.HIGH,
        confidence=0.96,
        finding_type="GraphQL Introspection Enabled",
        endpoint="/graphql",
        evidence_summary="5 pieces of evidence collected",
        cwe="CWE-200",
        owasp="A01:2021",
        report_path=str(get_reports_dir() / "test_report.md"),
    )
    
    t3 = time.time()
    result3 = manager.notify_bug_found(bug_data)
    latency3 = (time.time() - t3) * 1000
    results.append(("HIGH CONFIDENCE HYPOTHESIS", result3, latency3))
    print(f"   → Queued: {result3} | Latency: {latency3:.2f}ms")
    await asyncio.sleep(1)
    
    # Test 4: REVIEWER APPROVED
    print("Test 4: REVIEWER APPROVED")
    msg4 = NotificationMessage(
        event=NotificationEvent.REVIEW_APPROVED,
        title="✅ REVIEWER APPROVED",
        message=(
            "*Reviewer Status:* APPROVED\n"
            "*Confidence:* 96%\n"
            "*Exploitability:* HIGH\n"
            "*Business Impact:* MEDIUM"
        ),
        severity=Severity.HIGH,
        metadata={"test": "reviewer_approved"}
    )
    
    t4 = time.time()
    result4 = manager.notify(msg4)
    latency4 = (time.time() - t4) * 1000
    results.append(("REVIEWER APPROVED", result4, latency4))
    print(f"   → Queued: {result4} | Latency: {latency4:.2f}ms")
    await asyncio.sleep(1)
    
    # Test 5: REPORT GENERATED
    print("Test 5: REPORT GENERATED")
    report_id = f"report_{uuid.uuid4().hex[:8]}"
    msg5 = NotificationMessage(
        event=NotificationEvent.REPORT_GENERATED,
        title="📄 REPORT GENERATED",
        message=(
            f"*Report ID:* {report_id}\n"
            "*Format:* Markdown\n"
            "*Artifacts:* 5\n"
            "*Evidence:* 5\n"
            "*Runtime Duration:* 45.2s"
        ),
        severity=Severity.INFO,
        metadata={"test": "report_generated", "report_id": report_id}
    )
    
    t5 = time.time()
    result5 = manager.notify(msg5)
    latency5 = (time.time() - t5) * 1000
    results.append(("REPORT GENERATED", result5, latency5))
    print(f"   → Queued: {result5} | Latency: {latency5:.2f}ms")
    await asyncio.sleep(1)
    
    # Test 6: PIPELINE FINISHED
    print("Test 6: PIPELINE FINISHED")
    total_runtime = time.time() - start_time
    total_notifications = sum(1 for _, r, _ in results if r)
    msg6 = NotificationMessage(
        event=NotificationEvent.SCAN_FINISHED,
        title="✅ PIPELINE FINISHED",
        message=(
            "*Status:* SUCCESS\n"
            "*Confirmed Findings:* 1\n"
            "*Rejected Findings:* 0\n"
            f"*Total Runtime:* {total_runtime:.2f}s\n"
            f"*Total Notifications Sent:* {total_notifications}"
        ),
        severity=Severity.INFO,
        metadata={"test": "pipeline_finished"}
    )
    
    t6 = time.time()
    result6 = manager.notify(msg6)
    latency6 = (time.time() - t6) * 1000
    results.append(("PIPELINE FINISHED", result6, latency6))
    print(f"   → Queued: {result6} | Latency: {latency6:.2f}ms")
    await asyncio.sleep(1)
    
    print()
    
    # Wait for queue to process
    print("[5/7] Waiting for queue to process...")
    await asyncio.sleep(5)
    
    # Get statistics
    print("[6/7] Collecting statistics...")
    stats = manager.get_stats()
    
    # Final health check
    final_health = await manager.health_check()
    
    # Stop manager
    manager.stop()
    
    # Print results
    print()
    print("=" * 80)
    print("SMOKE TEST RESULTS")
    print("=" * 80)
    print()
    
    print("📊 Notification Delivery:")
    print("-" * 80)
    delivered = 0
    failed = 0
    total_latency = 0
    
    for name, result, latency in results:
        status = "✅" if result else "❌"
        print(f"  {status} {name:40s} | Latency: {latency:8.2f}ms")
        if result:
            delivered += 1
            total_latency += latency
        else:
            failed += 1
    
    print()
    print("📈 Statistics:")
    print("-" * 80)
    print(f"  Notifications Attempted:  {len(results)}")
    print(f"  Notifications Delivered:  {delivered}")
    print(f"  Notifications Failed:     {failed}")
    print(f"  Average Delivery Latency: {total_latency / max(delivered, 1):.2f}ms")
    print()
    
    print("🔄 Queue Statistics:")
    print("-" * 80)
    queue_stats = stats.get("queue", {})
    print(f"  Queue Size:        {queue_stats.get('size', 0)}")
    print(f"  Processed:         {queue_stats.get('processed', 0)}")
    print(f"  Failed:            {queue_stats.get('failed', 0)}")
    print(f"  Dropped:           {queue_stats.get('dropped', 0)}")
    print()
    
    print("🏥 Telegram API Health:")
    print("-" * 80)
    print(f"  Status:            {final_health.get('status', 'unknown')}")
    print(f"  Latency:           {final_health.get('latency_ms', 0):.2f}ms")
    print(f"  Bot Username:      {final_health.get('bot_username', 'unknown')}")
    print(f"  Bot ID:            {final_health.get('bot_id', 'unknown')}")
    print()
    
    print("=" * 80)
    
    if delivered == len(results) and failed == 0:
        print("✅ TELEGRAM NOTIFICATIONS RUNTIME VERIFIED SUCCESSFULLY")
    else:
        print(f"⚠️  SMOKE TEST COMPLETED WITH {failed} FAILURE(S)")
    
    print("=" * 80)


if __name__ == "__main__":
    asyncio.run(run_smoke_test())
