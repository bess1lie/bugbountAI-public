from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any


class NotificationEvent(str, Enum):
    SCAN_STARTED = "scan_started"
    TARGET_QUEUED = "target_queued"
    SCAN_FINISHED = "scan_finished"
    CHECKPOINT_CREATED = "checkpoint_created"
    CHECKPOINT_RESTORED = "checkpoint_restored"
    PIPELINE_PAUSED = "pipeline_paused"
    PIPELINE_RESUMED = "pipeline_resumed"
    PIPELINE_FAILED = "pipeline_failed"
    TASK_STARTED = "task_started"
    TASK_COMPLETED = "task_completed"
    TASK_FAILED = "task_failed"
    PLAN_CREATED = "plan_created"
    PLAN_REPLANNED = "plan_replanned"
    PLAN_CANCELLED = "plan_cancelled"
    HYPOTHESIS_CREATED = "hypothesis_created"
    HYPOTHESIS_CONFIRMED = "hypothesis_confirmed"
    REVIEW_APPROVED = "review_approved"
    REVIEW_REJECTED = "review_rejected"
    REPORT_GENERATED = "report_generated"
    CRITICAL_ERROR = "critical_error"
    BUG_FOUND = "bug_found"
    HIGH_CONFIDENCE_FINDING = "high_confidence_finding"
    TECH_DISCOVERY = "tech_discovery"
    NEW_ENDPOINT = "new_endpoint"
    NEW_SUBDOMAIN = "new_subdomain"
    NEW_TECHNOLOGY = "new_technology"
    NEW_GRAPHQL_ENDPOINT = "new_graphql_endpoint"
    NEW_SCHEMA = "new_schema"
    NEW_ADMIN_PANEL = "new_admin_panel"
    NEW_LOGIN = "new_login"
    NEW_SECRET = "new_secret"
    NEW_JAVASCRIPT = "new_javascript"
    NEW_PARAMETER = "new_parameter"
    NEW_INTERESTING_HEADER = "new_interesting_header"
    NEW_COOKIE = "new_cookie"
    NEW_ATTACK_PATH = "new_attack_path"
    RECOVERY_COMPLETE = "recovery_complete"
    ADAPTER_DISABLED = "adapter_disabled"
    ADAPTER_RECOVERED = "adapter_recovered"
    SYSTEM_ALERT = "system_alert"
    KNOWLEDGE_BASE_UPDATED = "knowledge_base_updated"
    SESSION_STARTED = "session_started"
    PHASE_STARTED = "phase_started"
    PHASE_FINISHED = "phase_finished"
    ACTIVE_TESTING_UPDATE = "active_testing_update"
    TARGET_EXHAUSTED = "target_exhausted"
    PROGRAM_EXHAUSTED = "program_exhausted"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class ProviderHealthStatus:
    status: str = "unknown"
    latency_ms: float = 0.0
    error: str | None = None
    details: dict[str, Any] = field(default_factory=dict)

    @property
    def is_healthy(self) -> bool:
        return self.status == "healthy"

@dataclass
class NotificationMessage:
    event: NotificationEvent
    title: str
    message: str
    severity: Severity = Severity.INFO
    timestamp: datetime = field(default_factory=datetime.now)
    metadata: dict[str, Any] = field(default_factory=dict)
    inline_keyboard: list[list[dict[str, str]]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "event": self.event.value,
            "title": self.title,
            "message": self.message,
            "severity": self.severity.value,
            "timestamp": self.timestamp.isoformat(),
            "metadata": self.metadata,
            "inline_keyboard": self.inline_keyboard,
        }


@dataclass
class BugFoundData:
    target: str
    program: str
    severity: Severity
    confidence: float
    finding_type: str
    endpoint: str
    method: str = "GET"
    status_code: int = 0
    evidence_summary: str = ""
    impact: str = ""
    cwe: str = ""
    owasp: str = ""
    cvss: float = 0.0
    runtime: str = ""
    adapter: str = ""
    technology: str = ""
    planner_id: str = ""
    task_id: str = ""
    correlation_id: str = ""
    checkpoint_id: str = ""
    artifacts: list[str] = field(default_factory=list)
    report_path: str = ""
    timestamp: datetime = field(default_factory=datetime.now)

    def to_metadata(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "program": self.program,
            "severity": self.severity.value,
            "confidence": self.confidence,
            "finding_type": self.finding_type,
            "endpoint": self.endpoint,
            "method": self.method,
            "status_code": self.status_code,
            "evidence_summary": self.evidence_summary,
            "impact": self.impact,
            "cwe": self.cwe,
            "owasp": self.owasp,
            "cvss": self.cvss,
            "runtime": self.runtime,
            "adapter": self.adapter,
            "technology": self.technology,
            "planner_id": self.planner_id,
            "task_id": self.task_id,
            "correlation_id": self.correlation_id,
            "checkpoint_id": self.checkpoint_id,
            "artifacts": self.artifacts,
            "report_path": self.report_path,
            "timestamp": self.timestamp.isoformat(),
        }


@dataclass
class ScanStartedData:
    target: str
    program: str
    start_time: datetime
    estimated_plan: str

    def to_metadata(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "program": self.program,
            "start_time": self.start_time.isoformat(),
            "estimated_plan": self.estimated_plan,
        }


@dataclass
class ScanFinishedData:
    target: str
    duration_seconds: float
    executed_tasks: int
    artifacts_collected: int
    hypotheses_created: int
    approved_findings: int
    rejected_findings: int
    reports_generated: int


    def to_metadata(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "duration_seconds": self.duration_seconds,
            "executed_tasks": self.executed_tasks,
            "artifacts_collected": self.artifacts_collected,
            "hypotheses_created": self.hypotheses_created,
            "approved_findings": self.approved_findings,
            "rejected_findings": self.rejected_findings,
            "reports_generated": self.reports_generated,
        }


@dataclass
class DiscoveryData:
    discovery_type: str
    target: str
    details: str
    confidence: float = 1.0
    timestamp: datetime = field(default_factory=datetime.now)

    def to_metadata(self) -> dict[str, Any]:
        return {
            "discovery_type": self.discovery_type,
            "target": self.target,
            "details": self.details,
            "confidence": self.confidence,
            "timestamp": self.timestamp.isoformat(),
        }


@dataclass
class BatchSummary:
    period_start: datetime
    period_end: datetime
    findings_by_severity: dict[str, int] = field(default_factory=dict)
    total_findings: int = 0
    total_discoveries: int = 0

    def to_metadata(self) -> dict[str, Any]:
        return {
            "period_start": self.period_start.isoformat(),
            "period_end": self.period_end.isoformat(),
            "findings_by_severity": self.findings_by_severity,
            "total_findings": self.total_findings,
            "total_discoveries": self.total_discoveries,
        }


@dataclass
class ProgressData:
    program: str = ""
    target: str = ""
    current_phase: str = ""
    current_action: str = ""
    progress_pct: float = 0.0
    endpoints_discovered: int = 0
    endpoints_testable: int = 0
    endpoints_tested: int = 0
    requests_sent: int = 0
    requests_per_sec: float = 0.0
    payloads_executed: int = 0
    targets_blocked_by_scope: int = 0
    in_scope_urls: int = 0
    out_of_scope_urls: int = 0
    queue_recon: int = 0
    queue_in_scope: int = 0
    queue_out_of_scope: int = 0
    queue_external: int = 0
    vuln_coverage: dict = field(default_factory=dict)
    params_tested: int = 0
    interesting_responses: int = 0
    hypotheses_remaining: int = 0
    potential_findings: int = 0
    verified_findings: int = 0
    targets_total: int = 0
    targets_completed: int = 0
    elapsed_seconds: float = 0.0
    estimated_remaining_seconds: float = 0.0
    next_action: str = ""
    subdomains: int = 0
    alive_hosts: int = 0
    urls_crawled: int = 0
    js_files: int = 0
    technologies: list[str] = field(default_factory=list)
    execution_time: str = ""
    target_queue: list[str] = field(default_factory=list)

    def to_metadata(self) -> dict[str, Any]:
        return {
            "program": self.program,
            "target": self.target,
            "current_phase": self.current_phase,
            "current_action": self.current_action,
            "progress_pct": self.progress_pct,
            "endpoints_discovered": self.endpoints_discovered,
            "endpoints_testable": self.endpoints_testable,
            "endpoints_tested": self.endpoints_tested,
            "requests_sent": self.requests_sent,
            "requests_per_sec": self.requests_per_sec,
            "payloads_executed": self.payloads_executed,
            "targets_blocked_by_scope": self.targets_blocked_by_scope,
            "in_scope_urls": self.in_scope_urls,
            "out_of_scope_urls": self.out_of_scope_urls,
            "queue_recon": self.queue_recon,
            "queue_in_scope": self.queue_in_scope,
            "queue_out_of_scope": self.queue_out_of_scope,
            "queue_external": self.queue_external,
            "vuln_coverage": self.vuln_coverage,
            "interesting_responses": self.interesting_responses,
            "hypotheses_remaining": self.hypotheses_remaining,
            "potential_findings": self.potential_findings,
            "verified_findings": self.verified_findings,
            "targets_total": self.targets_total,
            "targets_completed": self.targets_completed,
            "elapsed_seconds": self.elapsed_seconds,
            "estimated_remaining_seconds": self.estimated_remaining_seconds,
            "next_action": self.next_action,
            "subdomains": self.subdomains,
            "alive_hosts": self.alive_hosts,
            "urls_crawled": self.urls_crawled,
            "js_files": self.js_files,
            "technologies": self.technologies,
            "execution_time": self.execution_time,
        }
