from framework.dashboard.api import DashboardAPI
from framework.events.bus import EventBus
from framework.health.runtime_health import HealthMonitor
from framework.metrics.collector import MetricsCollector
from framework.telemetry.service import TelemetryService
from framework.target_manager.manager import TargetManager
from framework.target_manager.models import Target

class MockStateManager:
    def __init__(self):
        self.storage = {}
    def read(self, filename): return self.storage.get(filename, [])
    def write(self, filename, data, role=None, reason=None): self.storage[filename] = data

def test_api_health():
    sm = MockStateManager()
    bus = EventBus.get_instance()
    health = HealthMonitor(sm)
    metrics = MetricsCollector()
    telemetry = TelemetryService(sm)
    tm = TargetManager(sm)
    
    api = DashboardAPI(bus, health, metrics, telemetry, tm)
    
    response = api.handle_request("health")
    assert response.overall_status == "unknown"
    assert hasattr(response, "components")

def test_api_targets_pagination():
    sm = MockStateManager()
    bus = EventBus.get_instance()
    health = HealthMonitor(sm)
    metrics = MetricsCollector()
    telemetry = TelemetryService(sm)
    tm = TargetManager(sm)
    
    # Add 5 targets
    for i in range(5):
        tm.enqueue_target(Target(
            target_id=f"t{i}", domain="ex.com", base_url="http://ex.com", 
            program="p", scope="s"
        ))
        
    api = DashboardAPI(bus, health, metrics, telemetry, tm)
    
    # Request page 1, size 2
    response = api.handle_request("targets", {"page": 1, "page_size": 2})
    assert len(response.targets) == 2
    assert response.total == 5
    assert response.page == 1

def test_api_invalid_endpoint():
    sm = MockStateManager()
    bus = EventBus.get_instance()
    health = HealthMonitor(sm)
    metrics = MetricsCollector()
    telemetry = TelemetryService(sm)
    tm = TargetManager(sm)
    api = DashboardAPI(bus, health, metrics, telemetry, tm)
    
    response = api.handle_request("invalid_endpoint")
    assert response["error"] == "Endpoint not found"
    assert response["code"] == 404
