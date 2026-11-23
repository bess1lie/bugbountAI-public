from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class ReportFormat(Enum):
    MARKDOWN = "markdown"
    HTML = "html"
    JSON = "json"


class ReportSeverity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class CVSSData:
    score: float = 0.0
    vector: str = ""
    severity: str = "none"


@dataclass
class HTTPEvidence:
    request_method: str = "GET"
    request_path: str = "/"
    request_headers: dict[str, str] = field(default_factory=dict)
    request_cookies: dict[str, str] = field(default_factory=dict)
    request_body: str = ""
    response_status: int = 200
    response_headers: dict[str, str] = field(default_factory=dict)
    response_body: str = ""
    response_time_ms: float = 0.0


@dataclass
class ReproductionData:
    steps: list[str] = field(default_factory=list)
    curl: str = ""
    payload: str = ""
    target_url: str = ""


@dataclass
class ImpactData:
    impact: str = ""
    business_risk: str = ""
    data_sensitivity_risk: str = ""
    industry_risk: str = ""
    severity_justification: str = ""


@dataclass
class PlatformTemplate:
    name: str = ""
    body: str = ""
    notes: str = ""


@dataclass
class ReportFinding:
    name: str = ""
    title: str = ""
    description: str = ""
    severity: str = "medium"
    confidence: float = 0.0
    cvss_score: float = 0.0
    cvss_vector: str = ""
    cwe_id: str = ""
    target_url: str = ""
    additional_urls: list[str] = field(default_factory=list)
    technique: str = ""
    payload: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)
    technologies: list[dict[str, Any]] = field(default_factory=list)
    impact: ImpactData = field(default_factory=ImpactData)
    reproduction: ReproductionData = field(default_factory=ReproductionData)
    http_evidence: HTTPEvidence | None = None


@dataclass
class ReportMetadata:
    pipeline_id: str = ""
    session_id: str = ""
    target: str = ""
    target_url: str = ""
    generated_at: str = ""
    duration_seconds: float = 0.0
    finding_count: int = 0
    framework_version: str = "1.0.0"


@dataclass
class PlatformFormat:
    hackerone: str = ""
    bugcrowd: str = ""
    intigriti: str = ""
    generic: str = ""


@dataclass
class Report:
    title: str = ""
    format: ReportFormat = ReportFormat.MARKDOWN
    finding: ReportFinding = field(default_factory=ReportFinding)
    metadata: ReportMetadata = field(default_factory=ReportMetadata)
    raw_content: str = ""
    raw_data: dict[str, Any] = field(default_factory=dict)
    platform_formats: PlatformFormat = field(default_factory=PlatformFormat)
