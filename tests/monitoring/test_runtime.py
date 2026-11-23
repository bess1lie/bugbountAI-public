import asyncio
from framework.events.bus import EventBus
from framework.events.models import RuntimeEvent, EventType
from framework.health.runtime_health import HealthMonitor, HealthState
from framework.metrics.collector import MetricsCollector
from framework.monitoring.runtime_monitor import RuntimeMonitor

def run_async(coro):
    return asyncio.run(coro)

def test_health_tracking():
    health = HealthMonitor()
    health.register_component("Pipeline")
    
    # Initial state
    assert health.get_component_health("Pipeline").state == HealthState.UNKNOWN
    
    # Fail component
    health.update_state("Pipeline", HealthState.FAILED, "Crash")
    assert health.get_component_health("Pipeline").state == HealthState.FAILED
    assert health.get_overall_health() == HealthState.FAILED

def test_metrics_collection():
    collector = MetricsCollector()
    collector.record("test_metric", 1.0)
    collector.record("test_metric", 2.0)
    
    assert collector.get_current("test_metric") == 2.0
    assert collector.get_average("test_metric") == 1.5

def test_runtime_monitor_integration():
    EventBus._instance = None
    bus = EventBus.get_instance()
    health = HealthMonitor()
    metrics = MetricsCollector()
    RuntimeMonitor(bus, health, metrics)
    
    # Trigger an error event
    event = RuntimeEvent(
        event_type=EventType.ERROR_OCCURRED,
        payload={"component": "Scheduler", "message": "Timeout"},
        target_id="t1"
    )
    
    run_async(bus.publish(event))
    
    # Check if health was updated
    assert health.get_component_health("Scheduler").state == HealthState.FAILED
    # Check if metric was updated
    assert metrics.get_current("errors_total") == 1.0
