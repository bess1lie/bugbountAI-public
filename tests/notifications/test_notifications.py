import asyncio
import time
from unittest.mock import MagicMock, patch
from datetime import datetime

import pytest

from framework.notifications import (
    BugFoundData, DiscoveryData, NotificationConfig, NotificationEvent, NotificationMode,
    NotificationManager, NotificationMessage, ScanStartedData,
    Severity, TelegramProvider,
)
from framework.notifications.dedup import NotificationDeduplicator
from framework.notifications.batch import NotificationBatcher
from framework.notifications.health import NotificationHealthMonitor, ProviderHealthRecord, QueueHealthRecord
from framework.notifications.history import NotificationHistory, DeliveryRecord, ProviderDeliveryStats
from framework.notifications.queue import NotificationQueue, Priority


@pytest.fixture
def config():
    return NotificationConfig(
        enabled=True,
        telegram_bot_token="test_token",
        telegram_chat_id="123456",
        notification_mode=NotificationMode.VERBOSE,
    )


@pytest.fixture
def manager(config):
    return NotificationManager(config)


@pytest.fixture
def sample_message():
    return NotificationMessage(
        event=NotificationEvent.BUG_FOUND,
        title="Test Bug",
        message="Test message",
        severity=Severity.HIGH,
    )


class TestNotificationConfig:
    def test_from_env(self):
        with patch.dict("os.environ", {"TELEGRAM_BOT_TOKEN": "tok", "TELEGRAM_CHAT_ID": "123"}):
            cfg = NotificationConfig.from_env()
            assert cfg.telegram_bot_token == "tok"
            assert cfg.is_valid()

    def test_invalid_config(self):
        cfg = NotificationConfig()
        assert not cfg.is_valid()

    def test_should_notify_severity(self, config):
        assert config.should_notify_severity("critical")
        assert config.should_notify_severity("high")
        assert not config.should_notify_severity("low")


class TestNotificationDeduplicator:
    def test_dedup(self, sample_message):
        dedup = NotificationDeduplicator(window_seconds=300)
        assert dedup.should_send(sample_message)
        assert not dedup.should_send(sample_message)

    def test_different_messages(self):
        dedup = NotificationDeduplicator()
        m1 = NotificationMessage(event=NotificationEvent.BUG_FOUND, title="A", message="A", severity=Severity.HIGH)
        m2 = NotificationMessage(event=NotificationEvent.BUG_FOUND, title="B", message="B", severity=Severity.HIGH)
        assert dedup.should_send(m1)
        assert dedup.should_send(m2)


class TestNotificationBatcher:
    def test_batch_summary(self):
        batcher = NotificationBatcher(interval_seconds=0)
        m = NotificationMessage(event=NotificationEvent.BUG_FOUND, title="Bug", message="msg", severity=Severity.HIGH, metadata={"severity": "high"})
        batcher.add(m)
        assert batcher.should_flush()
        result = batcher.flush()
        assert result is not None
        assert "Итоги этапа" in result.title


class TestTelegramProvider:
    def test_escape_md(self, config):
        provider = TelegramProvider(config)
        assert "\\_" in provider._escape_md("_test_")

    def test_split_message(self, config):
        provider = TelegramProvider(config)
        parts = provider._split_message("a\n" * 5000, 4000)
        assert len(parts) >= 2

    def test_health_check_no_creds(self):
        cfg = NotificationConfig()
        provider = TelegramProvider(cfg)
        result = asyncio.run(provider.health_check())
        assert result.status == "unhealthy"


class TestNotificationManager:
    def test_notify_disabled(self):
        cfg = NotificationConfig(enabled=False)
        mgr = NotificationManager(cfg)
        msg = NotificationMessage(event=NotificationEvent.BUG_FOUND, title="T", message="M", severity=Severity.INFO)
        assert not mgr.notify(msg)

    @pytest.mark.asyncio
    async def test_notify_bug_found(self, config):
        mgr = NotificationManager(config)
        mock_provider = MagicMock()
        mock_provider.get_name.return_value = "mock"
        mgr.add_provider(mock_provider)
        data = BugFoundData(
            target="example.com", program="test", severity=Severity.HIGH,
            confidence=0.9, finding_type="XSS", endpoint="/page",
        )
        assert await mgr.notify_bug_found(data)


    @pytest.mark.asyncio
    async def test_notify_scan_started(self, config):
        mgr = NotificationManager(config)
        mock_provider = MagicMock()
        mock_provider.get_name.return_value = "mock"
        mgr.add_provider(mock_provider)
        data = ScanStartedData(target="example.com", program="test", start_time=datetime.now(), estimated_plan="full")
        assert await mgr.notify_scan_started(data)

    @pytest.mark.asyncio
    async def test_notify_discovery(self, config):
        mgr = NotificationManager(config)
        mock_provider = MagicMock()
        mock_provider.get_name.return_value = "mock"
        mgr.add_provider(mock_provider)
        data = DiscoveryData(discovery_type="endpoint", target="example.com", details="/api/v1")
        assert await mgr.notify_discovery(data)

    def test_get_stats(self, config):
        mgr = NotificationManager(config)
        stats = mgr.get_stats()
        assert "enabled" in stats
        assert "queue" in stats
        assert "health" in stats


class TestProviderHealthRecord:
    def test_initial_state(self):
        record = ProviderHealthRecord(provider_name="test")
        assert record.success_rate == 1.0
        assert record.average_latency_ms == 0.0
        assert record.is_healthy

    def test_record_success(self):
        record = ProviderHealthRecord(provider_name="test")
        record.record_success(100.0)
        assert record.success_count == 1
        assert record.total_attempts == 1
        assert record.average_latency_ms == 100.0
        assert record.last_success_time is not None

    def test_record_failure(self):
        record = ProviderHealthRecord(provider_name="test")
        record.record_failure(error="timeout")
        assert record.failure_count == 1
        assert record.total_attempts == 1
        assert record.last_error == "timeout"
        assert record.last_failure_time is not None
        assert record.consecutive_failures == 1

    def test_consecutive_failures_causes_unhealthy(self):
        record = ProviderHealthRecord(provider_name="test")
        for _ in range(5):
            record.record_failure("error")
        assert not record.is_healthy

    def test_success_resets_consecutive_failures(self):
        record = ProviderHealthRecord(provider_name="test")
        for _ in range(3):
            record.record_failure("error")
        assert record.consecutive_failures == 3
        record.record_success(50.0)
        assert record.consecutive_failures == 0
        assert record.last_error is None

    def test_success_rate_calculation(self):
        record = ProviderHealthRecord(provider_name="test")
        record.record_success(10.0)
        record.record_success(10.0)
        record.record_failure("error")
        assert record.success_rate == pytest.approx(2 / 3, rel=1e-4)
        assert record.is_healthy  # 66% success rate is above 0.5 threshold

    def test_low_success_rate_causes_unhealthy(self):
        record = ProviderHealthRecord(provider_name="test")
        record.record_failure("error")
        record.record_failure("error")
        record.record_success(10.0)
        assert record.success_rate == pytest.approx(1 / 3, rel=1e-4)
        assert not record.is_healthy  # 33% is below 0.5

    def test_recovery_attempt_tracking(self):
        record = ProviderHealthRecord(provider_name="test")
        assert record.recovery_attempts == 0
        record.record_recovery()
        assert record.recovery_attempts == 1
        assert record.consecutive_failures == 0

    def test_to_dict(self):
        record = ProviderHealthRecord(provider_name="test")
        record.record_success(50.0)
        d = record.to_dict()
        assert d["provider_name"] == "test"
        assert d["success_count"] == 1
        assert "average_latency_ms" in d


class TestQueueHealthRecord:
    def test_update(self):
        q = QueueHealthRecord()
        q.update(size=50, max_size=1000, processed=100, failed=2, dropped=1)
        assert q.current_size == 50
        assert q.utilization == 0.05
        assert q.peak_size == 50

    def test_peak_size(self):
        q = QueueHealthRecord()
        q.update(size=100, max_size=1000, processed=0, failed=0, dropped=0)
        q.update(size=200, max_size=1000, processed=0, failed=0, dropped=0)
        q.update(size=50, max_size=1000, processed=0, failed=0, dropped=0)
        assert q.peak_size == 200

    def test_to_dict(self):
        q = QueueHealthRecord()
        q.update(size=10, max_size=100, processed=50, failed=1, dropped=0)
        d = q.to_dict()
        assert d["current_size"] == 10
        assert d["utilization"] == 0.1


class TestNotificationHealthMonitor:
    def test_register_provider(self):
        monitor = NotificationHealthMonitor()
        record = monitor.register_provider("telegram")
        assert record.provider_name == "telegram"
        assert record.is_healthy

    def test_record_success(self):
        monitor = NotificationHealthMonitor()
        monitor.record_success("telegram", 150.0)
        record = monitor._providers["telegram"]
        assert record.success_count == 1
        assert record.average_latency_ms == 150.0

    def test_record_failure(self):
        monitor = NotificationHealthMonitor()
        monitor.record_failure("telegram", "connection error")
        record = monitor._providers["telegram"]
        assert record.failure_count == 1
        assert record.last_error == "connection error"

    def test_record_recovery(self):
        monitor = NotificationHealthMonitor()
        monitor.record_failure("telegram", "error")
        assert not monitor._providers["telegram"].is_healthy
        monitor.record_recovery("telegram")
        assert monitor._providers["telegram"].is_healthy

    def test_get_provider_health(self):
        monitor = NotificationHealthMonitor()
        monitor.record_success("telegram", 100.0)
        health = monitor.get_provider_health("telegram")
        assert health is not None
        assert health["provider_name"] == "telegram"

    def test_get_provider_health_unknown(self):
        monitor = NotificationHealthMonitor()
        assert monitor.get_provider_health("nonexistent") is None

    def test_get_unhealthy_providers(self):
        monitor = NotificationHealthMonitor()
        monitor.register_provider("healthy")
        monitor.record_success("healthy", 10.0)
        monitor.register_provider("sick")
        for _ in range(5):
            monitor.record_failure("sick", "fail")
        unhealthy = monitor.get_unhealthy_providers()
        names = [u["provider_name"] for u in unhealthy]
        assert "sick" in names
        assert "healthy" not in names

    def test_get_summary(self):
        monitor = NotificationHealthMonitor()
        monitor.record_success("telegram", 100.0)
        monitor.record_failure("slack", "timeout")
        monitor.update_queue_stats(size=5, max_size=100, processed=10, failed=1, dropped=0)
        summary = monitor.get_summary()
        assert summary["uptime_seconds"] >= 0
        assert summary["total_notifications_sent"] == 1
        assert summary["total_notifications_failed"] == 1
        assert "queue" in summary
        assert "telegram" in summary["providers"]

    def test_update_queue_stats(self):
        monitor = NotificationHealthMonitor()
        monitor.update_queue_stats(size=0, max_size=1000, processed=100, failed=2, dropped=1)
        assert monitor._queue.peak_size == 0
        monitor.update_queue_stats(size=50, max_size=1000, processed=100, failed=2, dropped=1)
        assert monitor._queue.peak_size == 50

    def test_update_dedup_stats(self):
        monitor = NotificationHealthMonitor()
        monitor.update_dedup_stats({"tracked_messages": 5, "window_seconds": 300})
        assert monitor._dedup_stats["tracked_messages"] == 5

    def test_health_integration_with_manager(self, config):
        mgr = NotificationManager(config)
        mock_provider = MagicMock()
        mock_provider.get_name.return_value = "mock"
        mock_provider.send.return_value = True
        mgr.add_provider(mock_provider)
        assert mgr.health_monitor is not None
        stats = mgr.get_stats()
        assert "health" in stats
        assert stats["health"]["total_notifications_sent"] >= 0


class TestNotificationManagerExtended:
    @pytest.mark.asyncio
    async def test_notify_checkpoint_created(self, config):
        mgr = NotificationManager(config)
        mock_provider = MagicMock()
        mock_provider.get_name.return_value = "mock"
        mgr.add_provider(mock_provider)
        assert await mgr.notify_checkpoint_created("cp_001", target="example.com")

    @pytest.mark.asyncio
    async def test_notify_recovery_complete(self, config):
        mgr = NotificationManager(config)
        mock_provider = MagicMock()
        mock_provider.get_name.return_value = "mock"
        mgr.add_provider(mock_provider)
        assert await mgr.notify_recovery_complete("state_manager", status="recovered")

    @pytest.mark.asyncio
    async def test_notify_pipeline_failed(self, config):
        mgr = NotificationManager(config)
        mock_provider = MagicMock()
        mock_provider.get_name.return_value = "mock"
        mgr.add_provider(mock_provider)
        assert await mgr.notify_pipeline_failed("scan", "connection timeout", target="example.com")

    @pytest.mark.asyncio
    async def test_notify_adapter_disabled(self, config):
        mgr = NotificationManager(config)
        mock_provider = MagicMock()
        mock_provider.get_name.return_value = "mock"
        mgr.add_provider(mock_provider)
        assert await mgr.notify_adapter_disabled("subfinder", "rate limit exceeded")

    @pytest.mark.asyncio
    async def test_notify_adapter_recovered(self, config):
        mgr = NotificationManager(config)
        mock_provider = MagicMock()
        mock_provider.get_name.return_value = "mock"
        mgr.add_provider(mock_provider)
        assert await mgr.notify_adapter_recovered("subfinder")

    @pytest.mark.asyncio
    async def test_notify_knowledge_base_updated(self, config):
        mgr = NotificationManager(config)
        mock_provider = MagicMock()
        mock_provider.get_name.return_value = "mock"
        mgr.add_provider(mock_provider)
        assert await mgr.notify_knowledge_base_updated("cwe_mapping", "CWE-79")

    @pytest.mark.asyncio
    async def test_notify_review_approved(self, config):
        mgr = NotificationManager(config)
        mock_provider = MagicMock()
        mock_provider.get_name.return_value = "mock"
        mgr.add_provider(mock_provider)
        assert await mgr.notify_review_approved("finding_001", "XSS", target="example.com", confidence=0.95)

    @pytest.mark.asyncio
    async def test_notify_bug_found_with_runtime_adapter_tech(self, config):
        mgr = NotificationManager(config)
        mock_provider = MagicMock()
        mock_provider.get_name.return_value = "mock"
        mgr.add_provider(mock_provider)
        data = BugFoundData(
            target="example.com", program="test", severity=Severity.HIGH,
            confidence=0.9, finding_type="XSS", endpoint="/page",
            runtime="python3.11", adapter="httpx", technology="FastAPI",
            cwe="CWE-79", owasp="A7:2017-XSS", cvss=6.1,
        )
        assert await mgr.notify_bug_found(data)

    @pytest.mark.asyncio
    async def test_notify_high_confidence_finding(self, config):
        mgr = NotificationManager(config)
        mock_provider = MagicMock()
        mock_provider.get_name.return_value = "mock"
        mgr.add_provider(mock_provider)
        assert await mgr.notify_high_confidence_finding(
            finding_id="f_001", finding_type="XSS", target="example.com",
            confidence=0.95, endpoint="/api",
        )

    @pytest.mark.asyncio
    async def test_notify_critical_finding(self, config):
        mgr = NotificationManager(config)
        mock_provider = MagicMock()
        mock_provider.get_name.return_value = "mock"
        mgr.add_provider(mock_provider)
        assert await mgr.notify_critical_finding(
            finding_id="f_002", finding_type="RCE", target="example.com",
            cvss=9.8, impact="Remote code execution",
        )

    @pytest.mark.asyncio
    async def test_notify_report_generated(self, config):
        mgr = NotificationManager(config)
        mock_provider = MagicMock()
        mock_provider.get_name.return_value = "mock"
        mgr.add_provider(mock_provider)
        assert await mgr.notify_report_generated(
            report_path="/tmp/report.md", target="example.com",
            findings_count=5, report_format="markdown",
        )

    @pytest.mark.asyncio
    async def test_notify_pipeline_finished(self, config):
        mgr = NotificationManager(config)
        mock_provider = MagicMock()
        mock_provider.get_name.return_value = "mock"
        mgr.add_provider(mock_provider)
        assert await mgr.notify_pipeline_finished(
            target="example.com", duration_seconds=120.5,
            tasks_executed=15, findings_found=3,
        )


class TestNotificationQueue:
    def test_submit_default_priority(self):
        q = NotificationQueue()
        msg = NotificationMessage(event=NotificationEvent.BUG_FOUND, title="T", message="M", severity=Severity.INFO)
        assert q.submit(msg)
        stats = q.get_stats()
        assert stats["queues"]["NORMAL"] == 1

    def test_submit_priority_levels(self):
        q = NotificationQueue()
        msg = NotificationMessage(event=NotificationEvent.BUG_FOUND, title="T", message="M", severity=Severity.INFO)
        assert q.submit(msg, priority=Priority.CRITICAL)
        assert q.submit(msg, priority=Priority.HIGH)
        assert q.submit(msg, priority=Priority.LOW)
        stats = q.get_stats()
        assert stats["queues"]["CRITICAL"] == 1
        assert stats["queues"]["HIGH"] == 1
        assert stats["queues"]["LOW"] == 1

    def test_submit_convenience_methods(self):
        q = NotificationQueue()
        msg = NotificationMessage(event=NotificationEvent.BUG_FOUND, title="T", message="M", severity=Severity.INFO)
        assert q.submit_critical(msg)
        assert q.submit_high(msg)
        assert q.submit_normal(msg)
        assert q.submit_low(msg)
        stats = q.get_stats()
        assert stats["queues"]["CRITICAL"] == 1
        assert stats["queues"]["HIGH"] == 1
        assert stats["queues"]["NORMAL"] == 1
        assert stats["queues"]["LOW"] == 1

    def test_priority_ordering(self):
        q = NotificationQueue(max_size=100)
        msg = NotificationMessage(event=NotificationEvent.BUG_FOUND, title="T", message="M", severity=Severity.INFO)
        q.submit(msg, priority=Priority.LOW)
        q.submit(msg, priority=Priority.CRITICAL)
        q.submit(msg, priority=Priority.NORMAL)

        first = q._get_next_message()
        assert first is not None
        assert first.priority == Priority.CRITICAL
        second = q._get_next_message()
        assert second is not None
        assert second.priority == Priority.NORMAL
        third = q._get_next_message()
        assert third is not None
        assert third.priority == Priority.LOW

    def test_queue_full_drops_lowest_priority(self):
        q = NotificationQueue(max_size=2)
        msg = NotificationMessage(event=NotificationEvent.BUG_FOUND, title="T", message="M", severity=Severity.INFO)
        assert q.submit(msg, priority=Priority.CRITICAL)
        assert q.submit(msg, priority=Priority.HIGH)
        assert not q.submit(msg, priority=Priority.NORMAL)
        stats = q.get_stats()
        assert stats["dropped"] == 1

    def test_rate_limiting(self):
        q = NotificationQueue(rate_limit_per_second=1000.0)
        msg = NotificationMessage(event=NotificationEvent.BUG_FOUND, title="T", message="M", severity=Severity.INFO)
        q.submit(msg)
        q._last_delivery_time = time.time()
        assert q._is_rate_limited()

    def test_rate_limiting_disabled(self):
        q = NotificationQueue(rate_limit_per_second=0.0)
        assert not q._is_rate_limited()

    def test_clear(self):
        q = NotificationQueue()
        msg = NotificationMessage(event=NotificationEvent.BUG_FOUND, title="T", message="M", severity=Severity.INFO)
        q.submit(msg, priority=Priority.CRITICAL)
        q.submit(msg, priority=Priority.HIGH)
        q.clear()
        stats = q.get_stats()
        assert stats["queue_size"] == 0

    def test_get_stats(self):
        q = NotificationQueue()
        msg = NotificationMessage(event=NotificationEvent.BUG_FOUND, title="T", message="M", severity=Severity.INFO)
        q.submit(msg)
        stats = q.get_stats()
        assert "queues" in stats
        assert "rate_limited" in stats
        assert stats["running"] is False

    def test_message_ordering_within_priority(self):
        q = NotificationQueue()
        msg = NotificationMessage(event=NotificationEvent.BUG_FOUND, title="T", message="M", severity=Severity.INFO)
        q.submit(msg, priority=Priority.NORMAL)
        q.submit(msg, priority=Priority.NORMAL)
        first = q._get_next_message()
        second = q._get_next_message()
        assert first is not None
        assert second is not None
        assert first.timestamp <= second.timestamp


class TestDeliveryRecord:
    def test_to_dict(self):
        record = DeliveryRecord(
            event="bug_found", title="Test", severity="high",
            provider="telegram", status="sent", latency_ms=150.0,
            timestamp=time.time(),
        )
        d = record.to_dict()
        assert d["event"] == "bug_found"
        assert d["provider"] == "telegram"
        assert d["status"] == "sent"
        assert "datetime" in d


class TestProviderDeliveryStats:
    def test_initial_state(self):
        stats = ProviderDeliveryStats()
        assert stats.total_sent == 0
        assert stats.success_rate == 1.0
        assert stats.average_latency_ms == 0.0

    def test_success_rate_calculation(self):
        stats = ProviderDeliveryStats()
        stats.total_sent = 8
        stats.total_failed = 2
        assert stats.success_rate == 0.8

    def test_average_latency(self):
        stats = ProviderDeliveryStats()
        stats.total_latency_ms = 500.0
        stats.latency_samples = 5
        assert stats.average_latency_ms == 100.0

    def test_to_dict(self):
        stats = ProviderDeliveryStats(total_sent=5, total_failed=1)
        d = stats.to_dict()
        assert d["total_sent"] == 5
        assert d["total_failed"] == 1
        assert "average_latency_ms" in d
        assert "success_rate" in d


class TestNotificationHistory:
    def test_record_delivery(self):
        history = NotificationHistory()
        msg = NotificationMessage(
            event=NotificationEvent.BUG_FOUND, title="Test",
            message="msg", severity=Severity.HIGH,
        )
        history.record_delivery(msg, "telegram", "sent", latency_ms=100.0)
        summary = history.get_summary()
        assert summary["total_records"] == 1
        assert summary["total_sent"] == 1

    def test_record_failure(self):
        history = NotificationHistory()
        msg = NotificationMessage(
            event=NotificationEvent.BUG_FOUND, title="Test",
            message="msg", severity=Severity.HIGH,
        )
        history.record_delivery(msg, "telegram", "failed", error="timeout")
        summary = history.get_summary()
        assert summary["total_failed"] == 1

    def test_get_recent(self):
        history = NotificationHistory()
        msg = NotificationMessage(
            event=NotificationEvent.BUG_FOUND, title="Test",
            message="msg", severity=Severity.HIGH,
        )
        for _ in range(5):
            history.record_delivery(msg, "telegram", "sent")
        recent = history.get_recent(3)
        assert len(recent) == 3

    def test_get_by_event(self):
        history = NotificationHistory()
        msg_bug = NotificationMessage(
            event=NotificationEvent.BUG_FOUND, title="Bug",
            message="msg", severity=Severity.HIGH,
        )
        msg_scan = NotificationMessage(
            event=NotificationEvent.SCAN_STARTED, title="Scan",
            message="msg", severity=Severity.INFO,
        )
        history.record_delivery(msg_bug, "telegram", "sent")
        history.record_delivery(msg_scan, "telegram", "sent")
        history.record_delivery(msg_bug, "telegram", "sent")
        records = history.get_by_event("bug_found")
        assert len(records) == 2

    def test_get_by_provider(self):
        history = NotificationHistory()
        msg = NotificationMessage(
            event=NotificationEvent.BUG_FOUND, title="Test",
            message="msg", severity=Severity.HIGH,
        )
        history.record_delivery(msg, "telegram", "sent")
        history.record_delivery(msg, "slack", "failed")
        records = history.get_by_provider("telegram")
        assert len(records) == 1

    def test_get_provider_stats(self):
        history = NotificationHistory()
        msg = NotificationMessage(
            event=NotificationEvent.BUG_FOUND, title="Test",
            message="msg", severity=Severity.HIGH,
        )
        history.record_delivery(msg, "telegram", "sent", latency_ms=50.0)
        history.record_delivery(msg, "telegram", "sent", latency_ms=150.0)
        stats = history.get_provider_stats()
        assert "telegram" in stats
        assert stats["telegram"]["total_sent"] == 2
        assert stats["telegram"]["average_latency_ms"] == 100.0

    def test_trim(self):
        history = NotificationHistory(max_records=3)
        msg = NotificationMessage(
            event=NotificationEvent.BUG_FOUND, title="Test",
            message="msg", severity=Severity.HIGH,
        )
        for _ in range(5):
            history.record_delivery(msg, "telegram", "sent")
        assert len(history._records) == 3

    def test_clear(self):
        history = NotificationHistory()
        msg = NotificationMessage(
            event=NotificationEvent.BUG_FOUND, title="Test",
            message="msg", severity=Severity.HIGH,
        )
        history.record_delivery(msg, "telegram", "sent")
        history.clear()
        assert len(history._records) == 0
        assert len(history._provider_stats) == 0

    def test_get_stats(self):
        history = NotificationHistory()
        msg = NotificationMessage(
            event=NotificationEvent.BUG_FOUND, title="Test",
            message="msg", severity=Severity.HIGH,
        )
        history.record_delivery(msg, "telegram", "sent")
        stats = history.get_stats()
        assert "total_records" in stats
        assert "total_sent" in stats
