from __future__ import annotations

from typing import Any, Dict, Optional
from framework.dashboard.models import (
    HealthResponse, MetricsResponse, RuntimeStateResponse,
    TargetsResponse, EventsResponse, TelemetryResponse
)
from framework.health.runtime_health import HealthMonitor
from framework.metrics.collector import MetricsCollector
from framework.telemetry.service import TelemetryService
from framework.events.bus import EventBus
from framework.target_manager.manager import TargetManager
from framework.state_manager.models import utcnow

class DashboardSerializer:
    @staticmethod
    def serialize_health(monitor: HealthMonitor) -> HealthResponse:
        return HealthResponse(
            overall_status=monitor.get_overall_health().value,
            components={name: c.to_dict() for name, c in monitor._health_registry.items()},
            timestamp=utcnow()
        )

    @staticmethod
    def serialize_metrics(collector: MetricsCollector) -> MetricsResponse:
        return MetricsResponse(
            metrics=collector.get_all_metrics(),
            timestamp=utcnow()
        )

    @staticmethod
    def serialize_runtime(pipeline_summary: Dict[str, Any], telemetry: TelemetryService) -> RuntimeStateResponse:
        return RuntimeStateResponse(
            status=pipeline_summary.get("status", "unknown"),
            cycle_count=pipeline_summary.get("cycle_count", 0),
            uptime=telemetry.get_uptime(),
            active_scans=pipeline_summary.get("active_scans", 0),
            total_targets=pipeline_summary.get("total_targets", 0),
            timestamp=utcnow()
        )

    @staticmethod
    def serialize_targets(manager: TargetManager, page: int = 1, page_size: int = 50, 
                          filter_status: Optional[str] = None) -> TargetsResponse:
        # Use the internal _get_all_targets method
        all_targets_dict = manager.get_all_targets()
        all_targets = list(all_targets_dict.values())
        
        if filter_status:
            all_targets = [t for t in all_targets if t.status.value == filter_status]
            
        summaries = [t.to_dict() for t in all_targets]
        
        start = (page - 1) * page_size
        end = start + page_size
        
        return TargetsResponse(
            targets=summaries[start:end],
            total=len(summaries),
            page=page,
            page_size=page_size
        )

    @staticmethod
    def serialize_events(bus: EventBus, page: int = 1, page_size: int = 50) -> EventsResponse:
        history = bus.get_history()
        summaries = [e.to_dict() for e in reversed(history)]
        
        start = (page - 1) * page_size
        end = start + page_size
        
        return EventsResponse(
            events=summaries[start:end],
            total=len(summaries),
            page=page,
            page_size=page_size
        )

    @staticmethod
    def serialize_telemetry(service: TelemetryService) -> TelemetryResponse:
        data = service.get_telemetry()
        return TelemetryResponse(
            version=data.get("version", "unknown"),
            uptime=data.get("uptime", 0.0),
            start_time=data.get("start_time", ""),
            components=data.get("components", {})
        )
