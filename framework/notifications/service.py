from __future__ import annotations

import logging
import threading
import time
from typing import Any, Optional
from framework.notifications.batch import NotificationBatcher
from framework.notifications.config import NotificationConfig
from framework.notifications.dedup import NotificationDeduplicator
from framework.notifications.health import NotificationHealthMonitor
from framework.notifications.history import NotificationHistory
from framework.notifications.models import (
    BugFoundData,
    NotificationMessage,
    ScanFinishedData,
    ScanStartedData,
)
from framework.notifications.provider import NotificationProvider
from framework.notifications.providers.base_provider import ProviderConfig
from framework.notifications.queue import NotificationQueue
from framework.notifications.filters import NotificationFilterEngine
from framework.notifications.subscribers import (
    TargetLifecycleSubscriber, 
    FindingLifecycleSubscriber, 
    SystemEventSubscriber
)
from framework.events.bus import EventBus
from framework.events.models import RuntimeEvent, EventType

from framework.notifications.providers.console_provider import ConsoleProvider
from framework.notifications.providers.telegram_provider import TelegramProvider

logger = logging.getLogger(__name__)

class NotificationManager:
    def __init__(self, config: NotificationConfig, state_manager=None):
        logger.info("[Notification] Manager created id=%s", id(self))
        self.config = config
        self._providers: list[NotificationProvider] = []
        self._queue = NotificationQueue()
        self._deduplicator = NotificationDeduplicator(config.dedup_window_seconds)
        self._batcher = NotificationBatcher(config.batch_interval_seconds)
        self._batch_thread: threading.Thread | None = None
        self.health_monitor = NotificationHealthMonitor()
        self._history = NotificationHistory()
        self._filter_engine = NotificationFilterEngine()
        self._running = False
        self._sent_count = 0
        self._failed_count = 0
        
        # Initialize default providers
        self._initialize_providers()
        
        # Event Bus Integration
        self.event_bus = EventBus.get_instance()
        self._setup_subscriptions()

    def _initialize_providers(self) -> None:
        # Always add console provider for logging
        self.add_provider(ConsoleProvider(ProviderConfig(enabled=True)))
        
        # Add Telegram provider if configured
        if self.config.is_valid():
            logger.info("[Notification] Telegram enabled")
            self.add_provider(TelegramProvider(self.config))
        else:
            logger.warning("[Notification] Telegram provider not added: missing bot token or chat id")


    def _setup_subscriptions(self) -> None:
        self.target_sub = TargetLifecycleSubscriber(self)
        self.finding_sub = FindingLifecycleSubscriber(self)
        self.system_sub = SystemEventSubscriber(self)
        
        target_events = [
            EventType.TARGET_DISCOVERED, EventType.TARGET_QUEUED, 
            EventType.TARGET_STARTED, EventType.TARGET_FINISHED, 
            EventType.TARGET_PAUSED
        ]
        for et in target_events:
            self.event_bus.subscribe(et, self.target_sub.handle)
            
        finding_events = [
            EventType.FINDING_CREATED, EventType.FINDING_VALIDATED, 
            EventType.FINDING_REJECTED
        ]
        for et in finding_events:
            self.event_bus.subscribe(et, self.finding_sub.handle)
            
        system_events = [
            EventType.ERROR_OCCURRED, EventType.RECOVERY_STARTED, 
            EventType.RECOVERY_FINISHED, EventType.PIPELINE_FINISHED,
            EventType.PIPELINE_STARTED, EventType.REPORT_GENERATED
        ]
        for et in system_events:
            self.event_bus.subscribe(et, self.system_sub.handle)

    def add_provider(self, provider: NotificationProvider) -> None:
        self._providers.append(provider)
        self.health_monitor.register_provider(provider.get_name())
        logger.info("Added notification provider: %s", provider.get_name())

    def start(self) -> None:
        logger.info("[Notification] start() called id=%s", id(self))
        if self._running:
            return
        if not self._providers:
            logger.warning("No notification providers configured")
            return
        self._running = True
        self._queue.start(self._process_message)
        self._start_batch_thread()
        logger.info("Notification manager started with %d providers", len(self._providers))

    def stop(self) -> None:
        if not self._running:
            return
        self._running = False
        self._queue.stop()
        if self._batch_thread:
            self._batch_thread.join(timeout=5.0)
        logger.info("Notification manager stopped")

    def notify(self, message: NotificationMessage, event: Optional[RuntimeEvent] = None) -> bool:
        logger.info("[Notification] ENTER notify")
        if not self.config.enabled:
            logger.warning("[Notification] notify() failed: config disabled")
            return False
        if not self._providers:
            logger.warning("[Notification] notify() failed: no providers")
            return False
        
        logger.info("[Notification] BEFORE filter engine")
        if event and not self._filter_engine.should_notify(event, {}):
            logger.info("[Notification] notify() filtered out by filter engine")
            return False
        logger.info("[Notification] AFTER filter engine")
    
        logger.info("[Notification] BEFORE deduplicator")
        if not self._deduplicator.should_send(message):
            logger.info("[Notification] notify() filtered out by deduplicator")
            return False
        logger.info("[Notification] AFTER deduplicator")
    
        # Safely handle severity (Enum or str)
        sev = message.severity
        sev_val = sev.value if hasattr(sev, "value") else sev
        logger.info("[Notification] BEFORE severity filter")
        if not self.config.should_notify_severity(sev_val):
            logger.info("[Notification] notify() filtered out by severity: %s", sev_val)
            return False
        logger.info("[Notification] AFTER severity filter")
    
        logger.info("[Notification] BEFORE queue.submit")
        result = self._queue.submit(message)
        logger.info("[Notification] AFTER queue.submit: %s", result)
        return result

    async def send_notification(self, level: str, message: str) -> bool:
        """Simple API for sending notifications without complex data models."""
        logger.info("[Notification] ENTER send_notification id=%s", id(self))
        from framework.notifications.models import NotificationMessage, Severity, NotificationEvent

        
        sev = Severity.INFO
        if level.upper() == "CRITICAL":
            sev = Severity.CRITICAL
        elif level.upper() == "HIGH":
            sev = Severity.HIGH
        elif level.upper() == "MEDIUM":
            sev = Severity.MEDIUM
        elif level.upper() == "LOW":
            sev = Severity.LOW
        
        msg = NotificationMessage(
            event=NotificationEvent.CRITICAL_ERROR,
            title="System Notification",
            message=message,
            severity=sev
        )
        return self.notify(msg)





    async def notify_bug_found(self, data: BugFoundData) -> bool:
        event = RuntimeEvent(
            event_type=EventType.FINDING_VALIDATED,
            payload=data.to_metadata(),
            target_id=data.target,
            finding_id=data.task_id or data.correlation_id
        )
        await self.event_bus.publish(event)
        return True

    async def notify_scan_started(self, data: ScanStartedData) -> bool:
        event = RuntimeEvent(
            event_type=EventType.PIPELINE_STARTED,
            payload=data.to_metadata(),
            target_id=data.target
        )
        await self.event_bus.publish(event)
        return True

    async def notify_scan_finished(self, data: ScanFinishedData) -> bool:
        event = RuntimeEvent(
            event_type=EventType.PIPELINE_FINISHED,
            payload=data.to_metadata(),
            target_id=data.target
        )
        await self.event_bus.publish(event)
        return True

    async def notify_discovery(self, data: Any) -> bool:
        event = RuntimeEvent(
            event_type=EventType.TARGET_DISCOVERED,
            payload=data.to_metadata() if hasattr(data, "to_metadata") else data,
            target_id=data.target if hasattr(data, "target") else "unknown"
        )
        await self.event_bus.publish(event)
        return True

    async def notify_checkpoint_created(self, checkpoint_id: str, target: str = "unknown") -> bool:
        event = RuntimeEvent(event_type=EventType.CHECKPOINT_CREATED, payload={"checkpoint_id": checkpoint_id}, target_id=target)
        await self.event_bus.publish(event)
        return True

    async def notify_recovery_complete(self, component: str, status: str = "recovered") -> bool:
        event = RuntimeEvent(event_type=EventType.RECOVERY_FINISHED, payload={"component": component, "status": status})
        await self.event_bus.publish(event)
        return True

    async def notify_pipeline_failed(self, pipeline_id: str, error: str, target: str = "unknown") -> bool:
        event = RuntimeEvent(event_type=EventType.ERROR_OCCURRED, payload={"pipeline_id": pipeline_id, "error": error}, target_id=target)
        await self.event_bus.publish(event)
        return True

    async def notify_adapter_disabled(self, adapter_name: str, reason: str) -> bool:
        event = RuntimeEvent(event_type=EventType.ERROR_OCCURRED, payload={"adapter": adapter_name, "reason": reason})
        await self.event_bus.publish(event)
        return True

    async def notify_adapter_recovered(self, adapter_name: str) -> bool:
        event = RuntimeEvent(event_type=EventType.RECOVERY_FINISHED, payload={"adapter": adapter_name})
        await self.event_bus.publish(event)
        return True

    async def notify_knowledge_base_updated(self, entry_type: str, entry_id: str) -> bool:
        event = RuntimeEvent(event_type=EventType.EVIDENCE_CREATED, payload={"entry_type": entry_type, "entry_id": entry_id})
        await self.event_bus.publish(event)
        return True

    async def notify_review_approved(self, finding_id: str, finding_type: str, target: str, confidence: float) -> bool:
        event = RuntimeEvent(event_type=EventType.FINDING_VALIDATED, payload={"finding_id": finding_id, "type": finding_type, "confidence": confidence}, target_id=target)
        await self.event_bus.publish(event)
        return True

    async def notify_high_confidence_finding(self, finding_id: str, finding_type: str, target: str, confidence: float, endpoint: str) -> bool:
        event = RuntimeEvent(event_type=EventType.FINDING_VALIDATED, payload={"finding_id": finding_id, "type": finding_type, "confidence": confidence, "endpoint": endpoint}, target_id=target)
        await self.event_bus.publish(event)
        return True

    async def notify_critical_finding(self, finding_id: str, finding_type: str, target: str, cvss: float, impact: str) -> bool:
        event = RuntimeEvent(event_type=EventType.FINDING_VALIDATED, payload={"finding_id": finding_id, "type": finding_type, "cvss": cvss, "impact": impact}, target_id=target)
        await self.event_bus.publish(event)
        return True

    async def notify_report_generated(self, report_path: str, target: str, findings_count: int, report_format: str) -> bool:
        event = RuntimeEvent(event_type=EventType.REPORT_GENERATED, payload={"path": report_path, "count": findings_count, "format": report_format}, target_id=target)
        await self.event_bus.publish(event)
        return True

    async def notify_pipeline_finished(self, target: str, duration_seconds: float, tasks_executed: int, findings_found: int) -> bool:
        event = RuntimeEvent(event_type=EventType.PIPELINE_FINISHED, payload={"duration": duration_seconds, "tasks": tasks_executed, "findings": findings_found}, target_id=target)
        await self.event_bus.publish(event)
        return True


    async def _process_message(self, message: NotificationMessage) -> bool:
        self._batcher.add(message)
        success_count = 0
        for provider in self._providers:
            try:
                start = time.monotonic()
                success = await provider.send(message)
                latency = (time.monotonic() - start) * 1000
                if success:
                    success_count += 1
                    self._sent_count += 1
                    self.health_monitor.record_success(provider.get_name(), latency)
                    self._history.record_delivery(
                        message=message,
                        provider=provider.get_name(),
                        status="sent",
                        latency_ms=latency,
                    )
                else:
                    self._failed_count += 1
                    self.health_monitor.record_failure(provider.get_name(), "send returned false", latency)
                    self._history.record_delivery(
                        message=message,
                        provider=provider.get_name(),
                        status="failed",
                        latency_ms=latency,
                        error="send returned false",
                    )
            except Exception as e:
                logger.error("Provider %s failed: %s", provider.get_name(), e)
                self._failed_count += 1
                self.health_monitor.record_failure(provider.get_name(), str(e))
                self._history.record_delivery(
                    message=message,
                    provider=provider.get_name(),
                    status="failed",
                    error=str(e),
                )
        
        queue_stats = self._queue.get_stats()
        self.health_monitor.update_queue_stats(
            size=queue_stats.get("queue_size", 0),
            max_size=queue_stats.get("max_size", 1000),
            processed=queue_stats.get("processed", 0),
            failed=queue_stats.get("failed", 0),
            dropped=queue_stats.get("dropped", 0),
        )
        self.health_monitor.update_dedup_stats(self._deduplicator.get_stats())
        return success_count > 0

    def _start_batch_thread(self) -> None:
        self._batch_thread = threading.Thread(target=self._batch_loop, daemon=True)
        self._batch_thread.start()

    def _batch_loop(self) -> None:
        while self._running:
            try:
                if self._batcher.should_flush():
                    batch_message = self._batcher.flush()
                    if batch_message:
                        self._queue.submit(batch_message)
                time.sleep(10)
            except Exception as e:
                logger.error("Batch loop error: %s", e)
                time.sleep(10)

    def get_stats(self) -> dict[str, Any]:
        return {
            "enabled": self.config.enabled,
            "providers": [p.get_name() for p in self._providers],
            "queue": self._queue.get_stats(),
            "deduplication": self._deduplicator.get_stats(),
            "batch": self._batcher.get_stats(),
            "health": self.health_monitor.get_summary(),
            "sent_count": self._sent_count,
            "failed_count": self._failed_count,
        }
