from __future__ import annotations

from typing import Any, Dict, Callable
from framework.dashboard.serializers import DashboardSerializer

class DashboardRouter:
    def __init__(self, api):
        self.api = api
        self._routes: Dict[str, Callable] = {
            "health": self._handle_health,
            "metrics": self._handle_metrics,
            "runtime": self._handle_runtime,
            "targets": self._handle_targets,
            "events": self._handle_events,
            "telemetry": self._handle_telemetry,
        }

    def resolve(self, endpoint: str, params: Dict[str, Any]) -> Any:
        handler = self._routes.get(endpoint)
        if not handler:
            return {"error": "Endpoint not found", "code": 404}
        return handler(params)

    def _handle_health(self, params: Dict[str, Any]) -> Any:
        return DashboardSerializer.serialize_health(self.api.health_monitor)

    def _handle_metrics(self, params: Dict[str, Any]) -> Any:
        return DashboardSerializer.serialize_metrics(self.api.metrics_collector)

    def _handle_runtime(self, params: Dict[str, Any]) -> Any:
        # Pipeline summary is usually provided by the PipelineOrchestrator
        summary = self.api.get_pipeline_summary()
        return DashboardSerializer.serialize_runtime(summary, self.api.telemetry_service)

    def _handle_targets(self, params: Dict[str, Any]) -> Any:
        page = int(params.get("page", 1))
        page_size = int(params.get("page_size", 50))
        status = params.get("status")
        return DashboardSerializer.serialize_targets(
            self.api.target_manager, page=page, page_size=page_size, filter_status=status
        )

    def _handle_events(self, params: Dict[str, Any]) -> Any:
        page = int(params.get("page", 1))
        page_size = int(params.get("page_size", 50))
        return DashboardSerializer.serialize_events(
            self.api.event_bus, page=page, page_size=page_size
        )

    def _handle_telemetry(self, params: Dict[str, Any]) -> Any:
        return DashboardSerializer.serialize_telemetry(self.api.telemetry_service)
