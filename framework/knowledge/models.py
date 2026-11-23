from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

logger = logging.getLogger(__name__)


class KnowledgeType(str, Enum):
    TECHNOLOGY = "technology"
    FINDING = "finding"
    DUPLICATE = "duplicate"
    FALSE_POSITIVE = "false_positive"
    LESSON = "lesson"
    PATTERN = "pattern"
    PROGRAM = "program"
    EVIDENCE_SIGNATURE = "evidence_signature"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class CWEEntry:
    cwe_id: str
    name: str
    description: str = ""
    url: str = ""
    related_cwes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "cwe_id": self.cwe_id,
            "name": self.name,
            "description": self.description,
            "url": self.url,
            "related_cwes": self.related_cwes,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CWEEntry:
        return cls(
            cwe_id=data["cwe_id"],
            name=data["name"],
            description=data.get("description", ""),
            url=data.get("url", ""),
            related_cwes=data.get("related_cwes", []),
        )


@dataclass
class OWASPEntry:
    owasp_id: str
    name: str
    category: str = ""
    description: str = ""
    url: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "owasp_id": self.owasp_id,
            "name": self.name,
            "category": self.category,
            "description": self.description,
            "url": self.url,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> OWASPEntry:
        return cls(
            owasp_id=data["owasp_id"],
            name=data["name"],
            category=data.get("category", ""),
            description=data.get("description", ""),
            url=data.get("url", ""),
        )


@dataclass
class CVEEntry:
    cve_id: str
    description: str
    severity: Severity = Severity.INFO
    cvss_score: float = 0.0
    affected_products: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    published_date: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "description": self.description,
            "severity": self.severity.value,
            "cvss_score": self.cvss_score,
            "affected_products": self.affected_products,
            "references": self.references,
            "published_date": self.published_date,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CVEEntry:
        return cls(
            cve_id=data["cve_id"],
            description=data["description"],
            severity=Severity(data.get("severity", "info")),
            cvss_score=data.get("cvss_score", 0.0),
            affected_products=data.get("affected_products", []),
            references=data.get("references", []),
            published_date=data.get("published_date", ""),
        )


@dataclass
class TechnologyEntry:
    tech_id: str
    name: str
    category: str
    versions: list[str] = field(default_factory=list)
    vendors: list[str] = field(default_factory=list)
    cves: list[str] = field(default_factory=list)
    fingerprints: list[dict[str, Any]] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    created_at: str = ""
    updated_at: str = ""

    def __post_init__(self) -> None:
        if not self.created_at:
            self.created_at = datetime.now(timezone.utc).isoformat()
        if not self.updated_at:
            self.updated_at = self.created_at

    def to_dict(self) -> dict[str, Any]:
        return {
            "tech_id": self.tech_id,
            "name": self.name,
            "category": self.category,
            "versions": self.versions,
            "vendors": self.vendors,
            "cves": self.cves,
            "fingerprints": self.fingerprints,
            "metadata": self.metadata,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TechnologyEntry:
        return cls(
            tech_id=data["tech_id"],
            name=data["name"],
            category=data["category"],
            versions=data.get("versions", []),
            vendors=data.get("vendors", []),
            cves=data.get("cves", []),
            fingerprints=data.get("fingerprints", []),
            metadata=data.get("metadata", {}),
            created_at=data.get("created_at", ""),
            updated_at=data.get("updated_at", ""),
        )


@dataclass
class FindingEntry:
    finding_id: str
    vulnerability_type: str
    target: str
    confidence: float
    severity: Severity = Severity.INFO
    evidence: list[str] = field(default_factory=list)
    cwe_ids: list[str] = field(default_factory=list)
    owasp_ids: list[str] = field(default_factory=list)
    cve_ids: list[str] = field(default_factory=list)
    remediation: str = ""
    status: str = "discovered"
    is_duplicate: bool = False
    is_false_positive: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)
    created_at: str = ""
    updated_at: str = ""

    def __post_init__(self) -> None:
        if not self.created_at:
            self.created_at = datetime.now(timezone.utc).isoformat()
        if not self.updated_at:
            self.updated_at = self.created_at

    @property
    def content_hash(self) -> str:
        content = f"{self.vulnerability_type}|{self.target}|{','.join(sorted(self.evidence))}"
        return hashlib.sha256(content.encode()).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "vulnerability_type": self.vulnerability_type,
            "target": self.target,
            "confidence": self.confidence,
            "severity": self.severity.value,
            "evidence": self.evidence,
            "cwe_ids": self.cwe_ids,
            "owasp_ids": self.owasp_ids,
            "cve_ids": self.cve_ids,
            "remediation": self.remediation,
            "status": self.status,
            "is_duplicate": self.is_duplicate,
            "is_false_positive": self.is_false_positive,
            "metadata": self.metadata,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> FindingEntry:
        return cls(
            finding_id=data["finding_id"],
            vulnerability_type=data["vulnerability_type"],
            target=data["target"],
            confidence=data["confidence"],
            severity=Severity(data.get("severity", "info")),
            evidence=data.get("evidence", []),
            cwe_ids=data.get("cwe_ids", []),
            owasp_ids=data.get("owasp_ids", []),
            cve_ids=data.get("cve_ids", []),
            remediation=data.get("remediation", ""),
            status=data.get("status", "discovered"),
            is_duplicate=data.get("is_duplicate", False),
            is_false_positive=data.get("is_false_positive", False),
            metadata=data.get("metadata", {}),
            created_at=data.get("created_at", ""),
            updated_at=data.get("updated_at", ""),
        )


@dataclass
class EvidenceSignature:
    signature_id: str
    name: str
    pattern: str
    pattern_type: str
    vulnerability_type: str
    weight: float = 1.0
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "signature_id": self.signature_id,
            "name": self.name,
            "pattern": self.pattern,
            "pattern_type": self.pattern_type,
            "vulnerability_type": self.vulnerability_type,
            "weight": self.weight,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EvidenceSignature:
        return cls(
            signature_id=data["signature_id"],
            name=data["name"],
            pattern=data["pattern"],
            pattern_type=data["pattern_type"],
            vulnerability_type=data["vulnerability_type"],
            weight=data.get("weight", 1.0),
            metadata=data.get("metadata", {}),
        )


@dataclass
class LessonEntry:
    lesson_id: str
    title: str
    description: str
    context: str = ""
    tags: list[str] = field(default_factory=list)
    related_findings: list[str] = field(default_factory=list)
    created_at: str = ""

    def __post_init__(self) -> None:
        if not self.created_at:
            self.created_at = datetime.now(timezone.utc).isoformat()

    def to_dict(self) -> dict[str, Any]:
        return {
            "lesson_id": self.lesson_id,
            "title": self.title,
            "description": self.description,
            "context": self.context,
            "tags": self.tags,
            "related_findings": self.related_findings,
            "created_at": self.created_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> LessonEntry:
        return cls(
            lesson_id=data["lesson_id"],
            title=data["title"],
            description=data["description"],
            context=data.get("context", ""),
            tags=data.get("tags", []),
            related_findings=data.get("related_findings", []),
            created_at=data.get("created_at", ""),
        )
