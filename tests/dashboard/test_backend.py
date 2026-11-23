from framework.dashboard.cache import DashboardCache
from framework.dashboard.services import DashboardServices
from framework.events.bus import EventBus
from framework.health.runtime_health import HealthMonitor
from framework.metrics.collector import MetricsCollector
from framework.telemetry.service import TelemetryService
from framework.target_manager.manager import TargetManager

class MockStateManager:
    def __init__(self):
        self.storage = {}
    def read(self, filename): return self.storage.get(filename, [])
    def write(self, filename, data, role=None, reason=None): self.storage[filename] = data

def test_cache_ttl():
    cache = DashboardCache(default_ttl=0.1)
    cache.set("key", "value")
    assert cache.get("key") == "value"
    import time
    time.sleep(0.2)
    assert cache.get("key") is None

def test_cache_invalidation():
    cache = DashboardCache()
    cache.set("targets_list", [1, 2, 3])
    cache.invalidate_pattern("targets_")
    assert cache.get("targets_list") is None

def test_dashboard_services_aggregation():
    sm = MockStateManager()
    bus = EventBus.get_instance()
    health = HealthMonitor(sm)
    metrics = MetricsCollector()
    telemetry = TelemetryService(sm)
    tm = TargetManager(sm)
    cache = DashboardCache()
    
    services = DashboardServices(bus, health, metrics, telemetry, tm, cache)
    
    overview = services.get_runtime_overview()
    assert "health" in overview
    assert "uptime" in overview
    
    stats = services.get_target_stats()
    assert "total" in stats
    assert "queued" in stats

def test_dashboard_view_integration():
    sm = MockStateManager()
    bus = EventBus.get_instance()
    health = HealthMonitor(sm)
    metrics = MetricsCollector()
    telemetry = TelemetryService(sm)
    tm = TargetManager(sm)
    cache = DashboardCache()
    
    services = DashboardServices(bus, health, metrics, telemetry, tm, cache)
    from framework.dashboard.views import DashboardView
    view = DashboardView(services)
    
    dashboard_data = view.get_main_dashboard_view()
    assert "overview" in dashboard_data
    assert "target_stats" in dashboard_data
