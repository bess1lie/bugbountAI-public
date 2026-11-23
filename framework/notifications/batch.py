from __future__ import annotations

import logging
import threading
import time
from collections import defaultdict
from datetime import datetime
from typing import Any

from framework.notifications.models import BatchSummary, NotificationEvent, NotificationMessage, Severity

logger = logging.getLogger(__name__)


class NotificationBatcher:
    def __init__(self, interval_seconds: int = 1800):
        self._interval_seconds = interval_seconds
        self._buffer: list[NotificationMessage] = []
        self._lock = threading.Lock()
        self._last_flush = time.time()
        self._batch_count = 0

    def add(self, message: NotificationMessage) -> None:
        with self._lock:
            self._buffer.append(message)

    def should_flush(self) -> bool:
        with self._lock:
            if not self._buffer:
                return False
            return time.time() - self._last_flush >= self._interval_seconds

    def flush(self) -> NotificationMessage | None:
        with self._lock:
            if not self._buffer:
                return None

            current_time = time.time()
            period_start = datetime.fromtimestamp(self._last_flush)
            period_end = datetime.fromtimestamp(current_time)

            summary = self._create_summary(period_start, period_end)
            self._buffer.clear()
            self._last_flush = current_time
            self._batch_count += 1

            return self._create_batch_message(summary)

    def _create_summary(self, period_start: datetime, period_end: datetime) -> BatchSummary:
        findings_by_severity: dict[str, int] = defaultdict(int)
        total_findings = 0
        total_discoveries = 0

        for message in self._buffer:
            if message.event in [
                NotificationEvent.BUG_FOUND,
                NotificationEvent.HYPOTHESIS_CONFIRMED,
                NotificationEvent.REVIEW_APPROVED,
            ]:
                severity = message.metadata.get("severity", "info")
                findings_by_severity[severity] += 1
                total_findings += 1
            elif message.event in [
                NotificationEvent.NEW_ENDPOINT,
                NotificationEvent.NEW_SUBDOMAIN,
                NotificationEvent.NEW_TECHNOLOGY,
                NotificationEvent.NEW_GRAPHQL_ENDPOINT,
                NotificationEvent.HIGH_CONFIDENCE_FINDING,
                NotificationEvent.HYPOTHESIS_CONFIRMED,
                NotificationEvent.ACTIVE_TESTING_UPDATE,
            ]:
                total_discoveries += 1

        return BatchSummary(
            period_start=period_start,
            period_end=period_end,
            findings_by_severity=dict(findings_by_severity),
            total_findings=total_findings,
            total_discoveries=total_discoveries,
        )

    def _create_batch_message(self, summary: BatchSummary) -> NotificationMessage:
        lines = [
            f"*Период:* {summary.period_start.strftime('%H:%M')} — {summary.period_end.strftime('%H:%M')}",
            "",
        ]

        if summary.total_findings > 0:
            lines.append("*Находки:*")
            for severity in ["critical", "high", "medium", "low"]:
                count = summary.findings_by_severity.get(severity, 0)
                if count > 0:
                    emoji = {"critical": "🚨", "high": "🟠", "medium": "🟡", "low": "🔵"}[severity]
                    lines.append(f"{emoji} {count} {severity.upper()}")
            lines.append("")

        if summary.total_discoveries > 0:
            lines.append(f"*Обнаружено:* {summary.total_discoveries}")

        message_text = "\n".join(lines)

        return NotificationMessage(
            event=NotificationEvent.SCAN_FINISHED,
            title="📊 Итоги этапа",
            message=message_text,
            severity=Severity.INFO,
            metadata=summary.to_metadata(),
        )

    def get_stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "buffer_size": len(self._buffer),
                "interval_seconds": self._interval_seconds,
                "batch_count": self._batch_count,
                "last_flush": self._last_flush,
            }

    def clear(self) -> None:
        with self._lock:
            self._buffer.clear()
            self._last_flush = time.time()
            self._batch_count = 0
