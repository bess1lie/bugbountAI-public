from __future__ import annotations

import time
import logging
from typing import Dict, Any
from framework.state_manager.manager import StateManager, Role

logger = logging.getLogger(__name__)

class TelemetryService:
    def __init__(self, state_manager: StateManager):
        self.state = state_manager
        self._telemetry_file = "runtime_telemetry.json"
        self._start_time = time.time()

    def get_uptime(self) -> float:
        return time.time() - self._start_time

    def record_runtime_info(self, version: str, components: Dict[str, str]) -> None:
        data = {
            "version": version,
            "start_time": self._start_time,
            "components": components,
            "uptime": self.get_uptime()
        }
        try:
            self.state.write(self._telemetry_file, data, Role.ANALYST, reason="Telemetry update")
        except Exception as e:
            logger.error("TelemetryService: failed to persist info: %s", e)

    def get_telemetry(self) -> Dict[str, Any]:
        return self.state.read(self._telemetry_file) or {}
