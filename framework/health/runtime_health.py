from __future__ import annotations

import logging
from typing import Dict, Optional
from framework.health.models import HealthState, ComponentHealth
from framework.state_manager.models import utcnow

logger = logging.getLogger(__name__)

class HealthMonitor:
    def __init__(self, state_manager=None):
        self.state = state_manager
        self._health_registry: Dict[str, ComponentHealth] = {}
        self._health_file = "runtime_health.json"

    def register_component(self, name: str) -> None:
        if name not in self._health_registry:
            self._health_registry[name] = ComponentHealth(component_name=name)
            self._persist()

    def update_state(self, name: str, state: HealthState, details: str = "") -> None:
        if name not in self._health_registry:
            self.register_component(name)
        
        comp = self._health_registry[name]
        comp.state = state
        comp.details = details
        comp.last_update = utcnow()
        
        if state == HealthState.FAILED:
            comp.error_count += 1
            
        self._persist()
        logger.info("HealthMonitor: component %s updated to %s (%s)", name, state.value, details)

    def get_component_health(self, name: str) -> Optional[ComponentHealth]:
        return self._health_registry.get(name)

    def get_all_health(self) -> Dict[str, ComponentHealth]:
        return self._health_registry

    def get_overall_health(self) -> HealthState:
        if not self._health_registry:
            return HealthState.UNKNOWN
        
        states = [c.state for c in self._health_registry.values()]
        if HealthState.FAILED in states:
            return HealthState.FAILED
        if HealthState.WARNING in states:
            return HealthState.WARNING
        if HealthState.DEGRADED in states:
            return HealthState.DEGRADED
        return HealthState.HEALTHY

    def _persist(self) -> None:
        if self.state:
            from framework.state_manager.manager import Role
            data = {name: c.to_dict() for name, c in self._health_registry.items()}
            self.state.write(self._health_file, data, Role.ANALYST, reason="Runtime health update")

    def load(self) -> None:
        if self.state:
            data = self.state.read(self._health_file)
            if data:
                for name, c_data in data.items():
                    self._health_registry[name] = ComponentHealth(
                        component_name=name,
                        state=HealthState(c_data["state"]),
                        last_update=c_data["last_update"],
                        details=c_data["details"],
                        error_count=c_data["error_count"],
                        recovery_attempts=c_data["recovery_attempts"]
                    )
