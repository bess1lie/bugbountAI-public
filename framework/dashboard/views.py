from __future__ import annotations

from typing import Any, Dict
from framework.dashboard.services import DashboardServices

class DashboardView:
    def __init__(self, services: DashboardServices):
        self.services = services

    def get_main_dashboard_view(self) -> Dict[str, Any]:
        """High-level aggregation for the main landing page."""
        return {
            "overview": self.services.get_runtime_overview(),
            "target_stats": self.services.get_target_stats(),
            "health_summary": self.services.get_health_summary(),
            "latest_events": self.services.get_event_timeline(limit=10)
        }

    def get_target_detail_view(self, target_id: str) -> Dict[str, Any]:
        target = self.services.target_manager.get_target(target_id)
        if not target:
            return {"error": "Target not found"}
        
        return {
            "details": target.to_dict(),
            "related_events": self.services.get_event_timeline(
                limit=50, 
                filter_type=None # Logic to filter by target_id would go here
            )
        }
