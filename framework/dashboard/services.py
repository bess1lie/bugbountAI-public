from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional
from framework.health.runtime_health import HealthMonitor
from framework.metrics.collector import MetricsCollector
from framework.telemetry.service import TelemetryService
from framework.target_manager.manager import TargetManager
from framework.events.bus import EventBus
from framework.dashboard.cache import DashboardCache

logger = logging.getLogger(__name__)

class DashboardServices:
    def __init__(
        self,
        event_bus: EventBus,
        health_monitor: HealthMonitor,
        metrics_collector: MetricsCollector,
        telemetry_service: TelemetryService,
        target_manager: TargetManager,
        cache: DashboardCache
    ):
        self.event_bus = event_bus
        self.health = health_monitor
        self.metrics = metrics_collector
        self.telemetry = telemetry_service
        self.target_manager = target_manager
        self.cache = cache
        
        # Initialize cache invalidation via EventBus
        self._setup_cache_invalidators()

    def _setup_cache_invalidators(self) -> None:
        # Invalidate specific caches based on event types
        from framework.events.models import EventType
        
        def invalidate_targets(event):
            self.cache.invalidate_pattern("targets_")
            
        def invalidate_health(event):
            self.cache.invalidate("system_health")
            
        self.event_bus.subscribe(EventType.TARGET_QUEUED, invalidate_targets)
        self.event_bus.subscribe(EventType.TARGET_FINISHED, invalidate_targets)
        self.event_bus.subscribe(EventType.ERROR_OCCURRED, invalidate_health)

    def get_runtime_overview(self) -> Dict[str, Any]:
        cache_key = "runtime_overview"
        cached = self.cache.get(cache_key)
        if cached:
            return cached
        
        # Aggregate from multiple sources
        data = {
            "health": self.health.get_overall_health().value,
            "uptime": self.telemetry.get_uptime(),
            "metrics": self.metrics.get_all_metrics(),
            "timestamp": self.health.utcnow() if hasattr(self.health, "utcnow") else ""
        }
        self.cache.set(cache_key, data, ttl=30.0)
        return data

    def get_target_stats(self) -> Dict[str, Any]:
        cache_key = "target_stats"
        cached = self.cache.get(cache_key)
        if cached:
            return cached
        
        targets = self.target_manager.get_all_targets().values()
        stats = {
            "total": len(targets),
            "queued": sum(1 for t in targets if t.status.value == "QUEUED"),
            "scanning": sum(1 for t in targets if t.status.value == "SCANNING"),
            "completed": sum(1 for t in targets if t.status.value == "COMPLETED"),
            "failed": sum(1 for t in targets if t.status.value == "FAILED"),
        }
        self.cache.set(cache_key, stats, ttl=60.0)
        return stats

    def get_event_timeline(self, limit: int = 100, filter_type: Optional[str] = None) -> List[Dict[str, Any]]:
        history = self.event_bus.get_history()
        events = [e.to_dict() for e in reversed(history)]
        
        if filter_type:
            events = [e for e in events if e["event_type"] == filter_type]
            
        return events[:limit]

    def get_health_summary(self) -> Dict[str, Any]:
        return {
            "overall": self.health.get_overall_health().value,
            "components": {n: c.to_dict() for n, c in self.health._health_registry.items()}
        }
