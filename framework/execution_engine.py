from __future__ import annotations

import json
import logging
import time as _time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from framework.core.adapter_base import Adapter, AdapterResult
from framework.paths import get_journals_dir, secure_directory

logger = logging.getLogger(__name__)


@dataclass
class ExecutionTask:
    capability_id: str
    target: str
    params: dict[str, Any] = field(default_factory=dict)
    timeout: int = 120


@dataclass
class ExecutionRecord:
    task: ExecutionTask
    result: AdapterResult
    adapter_name: str
    run_id: str
    timestamp: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "timestamp": self.timestamp,
            "capability_id": self.task.capability_id,
            "target": self.task.target,
            "adapter": self.adapter_name,
            "success": self.result.success,
            "data_count": len(self.result.data),
            "duration_seconds": self.result.duration_seconds,
            "error": self.result.error,
            "artifact_path": self.result.artifact_path,
        }


class ExecutionEngine:
    def __init__(self, journal_dir: str | Path | None = None,
                 notification_manager: Any = None,
                 scope_validator: Any = None,
                 session_injector: Any = None):
        self._adapters: dict[str, Adapter] = {}
        self.journal_dir = Path(journal_dir if journal_dir is not None else get_journals_dir())
        self.journal_dir = secure_directory(self.journal_dir)
        self._notification_manager = notification_manager
        self._scope_validator = scope_validator
        self._session_injector = session_injector
        self._load_default_adapters()

    def _load_default_adapters(self) -> None:
        try:
            import framework.adapters as adapters
            for name in getattr(adapters, "__all__", []):
                if name == "TechAwareVulnRouter" or name == "TechnologyFingerprinter":
                    continue
                adapter_cls = getattr(adapters, name)
                if isinstance(adapter_cls, type):
                    self.register(adapter_cls())
        except Exception as e:
            logger.error("ExecutionEngine: failed to load default adapters: %s", e)

    def register(self, adapter: Adapter) -> None:
        if adapter.capability_id in self._adapters:
            logger.warning("Overwriting adapter for capability '%s'", adapter.capability_id)
        self._adapters[adapter.capability_id] = adapter
        self._track_health(adapter.tool_name)

    def resolve(self, capability_id: str) -> Adapter | None:
        adapter = self._adapters.get(capability_id)
        if adapter is None:
            return None
        return adapter

    @staticmethod
    def _track_health(adapter_id: str) -> None:
        try:
            from framework.adapter_health.monitor import AdapterHealthMonitor
            AdapterHealthMonitor.get_instance().register_adapter(adapter_id)
        except Exception:
            pass

    @staticmethod
    def _record_adapter_health(adapter_id: str, success: bool, latency_ms: float) -> None:
        try:
            from framework.adapter_health.monitor import AdapterHealthMonitor
            monitor = AdapterHealthMonitor.get_instance()
            if success:
                monitor.record_success(adapter_id, latency_ms)
            else:
                monitor.record_failure(adapter_id, latency_ms)
            monitor.auto_manage()
        except Exception:
            pass

    def capabilities(self) -> list[str]:
        return list(self._adapters.keys())

    def execute(self, task: ExecutionTask) -> ExecutionRecord:
        adapter = self.resolve(task.capability_id)
        if adapter is None:
            raise ValueError(f"No adapter registered for capability '{task.capability_id}'")

        if self._scope_validator:
            domain = self._extract_domain(task.target)
            if domain and not self._scope_validator.validate_target(domain).in_scope:
                logger.info(
                    "Engine: BLOCKED %s on %s — OUT_OF_SCOPE",
                    task.capability_id, task.target,
                )
                return ExecutionRecord(
                    task=task,
                    result=AdapterResult(success=False, error=f"Target {task.target} is out of scope"),
                    adapter_name="scope_gate",
                    run_id="blocked_out_of_scope",
                    timestamp=datetime.now(timezone.utc).isoformat(),
                )

        run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ_%f")[:22]
        timestamp = datetime.now(timezone.utc).isoformat()

        logger.info(
            "Engine: executing %s on %s via %s (run_id=%s)",
            task.capability_id, task.target, adapter.tool_name, run_id,
        )

        enriched_params = dict(task.params)
        if self._session_injector:
            enriched_params = self._session_injector.inject_into_kwargs(task.target, enriched_params)

        start = _time.monotonic()
        result = adapter.run(target=task.target, timeout=task.timeout, **enriched_params)
        elapsed = (_time.monotonic() - start) * 1000

        self._record_adapter_health(adapter.tool_name, result.success, elapsed)

        record = ExecutionRecord(
            task=task,
            result=result,
            adapter_name=adapter.tool_name,
            run_id=run_id,
            timestamp=timestamp,
        )

        self._journal(record)

        if not result.success and self._notification_manager:
            from framework.notifications.models import NotificationEvent, NotificationMessage, Severity
            message = NotificationMessage(
                event=NotificationEvent.TASK_FAILED,
                title="⚠️ Task Failed",
                message=f"Capability '{task.capability_id}' on {task.target} via {adapter.tool_name}: {result.error}",
                severity=Severity.HIGH,
                metadata={
                    "capability_id": task.capability_id,
                    "target": task.target,
                    "adapter": adapter.tool_name,
                    "error": result.error,
                    "run_id": run_id,
                },
            )
            self._notification_manager.notify(message)

        return record

    def _journal(self, record: ExecutionRecord) -> None:
        entry = record.to_dict()
        entry["task_params"] = dict(record.task.params)
        fpath = self.journal_dir / f"{record.run_id}.json"
        fpath.write_text(json.dumps(entry, indent=2))
        try:
            fpath.chmod(0o600)
        except OSError:
            pass

    def get_journal(self, limit: int = 20) -> list[dict[str, Any]]:
        files = sorted(self.journal_dir.glob("*.json"), reverse=True)[:limit]
        entries = []
        for f in files:
            try:
                entries.append(json.loads(f.read_text()))
            except json.JSONDecodeError:
                continue
        return entries

    @staticmethod
    def _extract_domain(url_or_domain: str) -> str:
        if not url_or_domain:
            return ""
        if "://" in url_or_domain:
            parsed = urlparse(url_or_domain)
            return (parsed.hostname or "").lower()
        if url_or_domain.startswith("/") or "." not in url_or_domain:
            return ""
        return url_or_domain.lower()
