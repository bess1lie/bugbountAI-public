from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List

@dataclass
class HealthResponse:
    overall_status: str
    components: Dict[str, Any]
    timestamp: str

@dataclass
class MetricsResponse:
    metrics: Dict[str, Any]
    timestamp: str

@dataclass
class RuntimeStateResponse:
    status: str
    cycle_count: int
    uptime: float
    active_scans: int
    total_targets: int
    timestamp: str

@dataclass
class TargetsResponse:
    targets: List[Dict[str, Any]]
    total: int
    page: int
    page_size: int

@dataclass
class FindingsResponse:
    findings: List[Dict[str, Any]]
    total: int
    page: int
    page_size: int

@dataclass
class EventsResponse:
    events: List[Dict[str, Any]]
    total: int
    page: int
    page_size: int

@dataclass
class TelemetryResponse:
    version: str
    uptime: float
    start_time: str
    components: Dict[str, str]
