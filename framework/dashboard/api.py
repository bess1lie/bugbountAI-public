from __future__ import annotations

from typing import Any, Dict, Optional
from framework.events.bus import EventBus
from framework.health.runtime_health import HealthMonitor
from framework.metrics.collector import MetricsCollector
from framework.telemetry.service import TelemetryService
from framework.target_manager.manager import TargetManager
from framework.dashboard.router import DashboardRouter

class DashboardAPI:
    def __init__(
        self, 
        event_bus: EventBus,
        health_monitor: HealthMonitor,
        metrics_collector: MetricsCollector,
        telemetry_service: TelemetryService,
        target_manager: TargetManager,
        pipeline_orchestrator: Any = None
    ):
        self.event_bus = event_bus
        self.health_monitor = health_monitor
        self.metrics_collector = metrics_collector
        self.telemetry_service = telemetry_service
        self.target_manager = target_manager
        self.pipeline = pipeline_orchestrator
        
        self.router = DashboardRouter(self)

    def get_pipeline_summary(self) -> Dict[str, Any]:
        if self.pipeline:
            return self.pipeline.get_summary()
        return {"status": "unavailable", "cycle_count": 0}

    def handle_request(self, endpoint: str, params: Optional[Dict[str, Any]] = None) -> Any:
        """
        Main entry point for the API. 
        Returns a response model or an error dict.
        """
        params = params or {}
        return self.router.resolve(endpoint, params)
