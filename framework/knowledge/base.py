from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any

from framework.knowledge.indexes import KnowledgeIndex, SimilarityEngine
from framework.knowledge.models import (
    CVEEntry,
    CWEEntry,
    EvidenceSignature,
    FindingEntry,
    LessonEntry,
    OWASPEntry,
    TechnologyEntry,
)
from framework.knowledge.persistence import KnowledgePersistence
from framework.paths import get_knowledge_dir

logger = logging.getLogger(__name__)


class KnowledgeBase:
    _instance: KnowledgeBase | None = None

    def __init__(self, data_dir: str | Path | None = None, notification_manager: Any = None):
        self._persistence = KnowledgePersistence(
            data_dir if data_dir is not None else get_knowledge_dir()
        )
        self._notification_manager = notification_manager
        self._technologies: dict[str, TechnologyEntry] = {}
        self._findings: dict[str, FindingEntry] = {}
        self._lessons: dict[str, LessonEntry] = {}
        self._evidence_signatures: dict[str, EvidenceSignature] = {}
        self._cwe_db: dict[str, CWEEntry] = {}
        self._owasp_db: dict[str, OWASPEntry] = {}
        self._cve_db: dict[str, CVEEntry] = {}

        self._finding_index = KnowledgeIndex()
        self._similarity_engine = SimilarityEngine(threshold=0.7)

        self._load_all()

        if KnowledgeBase._instance is None:
            KnowledgeBase._instance = self

    @classmethod
    def get_instance(cls) -> KnowledgeBase:
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    @classmethod
    def reset_instance(cls) -> None:
        cls._instance = None

    def _load_all(self) -> None:
        tech_data = self._persistence.load("technologies")
        for tech_id, tech_dict in tech_data.items():
            self._technologies[tech_id] = TechnologyEntry.from_dict(tech_dict)

        findings_data = self._persistence.load("findings")
        for finding_id, finding_dict in findings_data.items():
            finding = FindingEntry.from_dict(finding_dict)
            self._findings[finding_id] = finding
            self._finding_index.add_document(finding_id, finding.to_dict())
            self._similarity_engine.add_item(finding_id, finding.to_dict())

        lessons_data = self._persistence.load("lessons")
        for lesson_id, lesson_dict in lessons_data.items():
            self._lessons[lesson_id] = LessonEntry.from_dict(lesson_dict)

        signatures_data = self._persistence.load("evidence_signatures")
        for sig_id, sig_dict in signatures_data.items():
            self._evidence_signatures[sig_id] = EvidenceSignature.from_dict(sig_dict)

        cwe_data = self._persistence.load("cwe_db")
        for cwe_id, cwe_dict in cwe_data.items():
            self._cwe_db[cwe_id] = CWEEntry.from_dict(cwe_dict)

        owasp_data = self._persistence.load("owasp_db")
        for owasp_id, owasp_dict in owasp_data.items():
            self._owasp_db[owasp_id] = OWASPEntry.from_dict(owasp_dict)

        cve_data = self._persistence.load("cve_db")
        for cve_id, cve_dict in cve_data.items():
            self._cve_db[cve_id] = CVEEntry.from_dict(cve_dict)

        logger.info(
            "KnowledgeBase loaded: %d technologies, %d findings, %d lessons, %d signatures",
            len(self._technologies),
            len(self._findings),
            len(self._lessons),
            len(self._evidence_signatures),
        )

    def _save_all(self) -> None:
        self._persistence.save("technologies", {k: v.to_dict() for k, v in self._technologies.items()})
        self._persistence.save("findings", {k: v.to_dict() for k, v in self._findings.items()})
        self._persistence.save("lessons", {k: v.to_dict() for k, v in self._lessons.items()})
        self._persistence.save("evidence_signatures", {k: v.to_dict() for k, v in self._evidence_signatures.items()})
        self._persistence.save("cwe_db", {k: v.to_dict() for k, v in self._cwe_db.items()})
        self._persistence.save("owasp_db", {k: v.to_dict() for k, v in self._owasp_db.items()})
        self._persistence.save("cve_db", {k: v.to_dict() for k, v in self._cve_db.items()})
        self._persistence.increment_version()

    def add_technology(self, tech: TechnologyEntry) -> None:
        self._technologies[tech.tech_id] = tech
        self._save_all()

    def get_technology(self, tech_id: str) -> TechnologyEntry | None:
        return self._technologies.get(tech_id)

    def search_technologies(self, query: str) -> list[TechnologyEntry]:
        query_lower = query.lower()
        results = []
        for tech in self._technologies.values():
            if (
                query_lower in tech.name.lower()
                or query_lower in tech.category.lower()
                or any(query_lower in v.lower() for v in tech.versions)
            ):
                results.append(tech)
        return results

    def add_finding(self, finding: FindingEntry) -> None:
        self._findings[finding.finding_id] = finding
        self._finding_index.add_document(finding.finding_id, finding.to_dict())
        self._similarity_engine.add_item(finding.finding_id, finding.to_dict())
        self._save_all()
        if self._notification_manager:
            from framework.notifications.models import NotificationEvent, NotificationMessage, Severity
            message = NotificationMessage(
                event=NotificationEvent.KNOWLEDGE_BASE_UPDATED,
                title="📚 Knowledge Base Updated",
                message=f"New finding: {finding.vulnerability_type} - {finding.target}",
                severity=Severity.INFO,
                metadata={
                    "entry_type": "finding",
                    "finding_id": finding.finding_id,
                    "vulnerability_type": finding.vulnerability_type,
                    "target": finding.target,
                },
            )
            self._notification_manager.notify(message)

    def get_finding(self, finding_id: str) -> FindingEntry | None:
        return self._findings.get(finding_id)

    def search_findings(self, query: str, top_k: int = 10) -> list[tuple[str, float]]:
        return self._finding_index.search(query, top_k)

    def find_similar_findings(self, finding: FindingEntry, top_k: int = 5) -> list[tuple[str, float]]:
        return self._similarity_engine.find_similar(finding.to_dict(), top_k)

    @staticmethod
    def _host_of(target: str) -> str | None:
        """Extract a comparable hostname from a target (URL or free-form text)."""
        match = re.search(r"(?<![\w-])([a-z0-9-]+(?:\.[a-z0-9-]+)+)", target.lower())
        if not match:
            return None
        host = match.group(1)
        return host[4:] if host.startswith("www.") else host

    @staticmethod
    def _vuln_key(vulnerability_type: str) -> str:
        return re.sub(r"[^a-z0-9]+", " ", vulnerability_type.lower()).strip()

    def is_duplicate_finding(self, finding: FindingEntry) -> bool:
        """Only consider findings for the same host and vulnerability class.

        Plain text similarity is too broad on its own: generic descriptions
        (e.g. "Business Logic Vulnerability|/_layout/admin") otherwise match
        findings from unrelated programs and suppress every new hypothesis.
        """
        host = self._host_of(finding.target)
        vuln_key = self._vuln_key(finding.vulnerability_type)
        candidates = {
            finding_id for finding_id, existing in self._findings.items()
            if self._host_of(existing.target) == host
            and self._vuln_key(existing.vulnerability_type) == vuln_key
        }
        if not candidates:
            return False
        return any(
            finding_id in candidates
            for finding_id, _score in self._similarity_engine.find_similar(
                finding.to_dict(), top_k=10
            )
        )

    def mark_finding_duplicate(self, finding_id: str) -> None:
        if finding_id in self._findings:
            self._findings[finding_id].is_duplicate = True
            self._save_all()

    def mark_finding_false_positive(self, finding_id: str) -> None:
        if finding_id in self._findings:
            self._findings[finding_id].is_false_positive = True
            self._save_all()

    def get_all_findings(self) -> list[FindingEntry]:
        return list(self._findings.values())

    def add_lesson(self, lesson: LessonEntry) -> None:
        self._lessons[lesson.lesson_id] = lesson
        self._save_all()

    def get_lesson(self, lesson_id: str) -> LessonEntry | None:
        return self._lessons.get(lesson_id)

    def get_all_lessons(self) -> list[LessonEntry]:
        return list(self._lessons.values())

    def add_evidence_signature(self, signature: EvidenceSignature) -> None:
        self._evidence_signatures[signature.signature_id] = signature
        self._save_all()

    def get_evidence_signature(self, signature_id: str) -> EvidenceSignature | None:
        return self._evidence_signatures.get(signature_id)

    def get_all_evidence_signatures(self) -> list[EvidenceSignature]:
        return list(self._evidence_signatures.values())

    def add_cwe(self, cwe: CWEEntry) -> None:
        self._cwe_db[cwe.cwe_id] = cwe
        self._save_all()

    def get_cwe(self, cwe_id: str) -> CWEEntry | None:
        return self._cwe_db.get(cwe_id)

    def add_owasp(self, owasp: OWASPEntry) -> None:
        self._owasp_db[owasp.owasp_id] = owasp
        self._save_all()

    def get_owasp(self, owasp_id: str) -> OWASPEntry | None:
        return self._owasp_db.get(owasp_id)

    def add_cve(self, cve: CVEEntry) -> None:
        self._cve_db[cve.cve_id] = cve
        self._save_all()

    def get_cve(self, cve_id: str) -> CVEEntry | None:
        return self._cve_db.get(cve_id)

    def export_all(self, export_dir: str) -> None:
        self._persistence.export_all(export_dir)

    def import_all(self, import_dir: str) -> None:
        self._persistence.import_all(import_dir)
        self._load_all()

    def get_statistics(self) -> dict[str, Any]:
        return {
            "version": self._persistence.get_version(),
            "technologies": len(self._technologies),
            "findings": len(self._findings),
            "lessons": len(self._lessons),
            "evidence_signatures": len(self._evidence_signatures),
            "cwe_entries": len(self._cwe_db),
            "owasp_entries": len(self._owasp_db),
            "cve_entries": len(self._cve_db),
            "finding_index": self._finding_index.get_statistics(),
            "similarity_engine": self._similarity_engine.get_statistics(),
            "persistence": self._persistence.get_statistics(),
        }

    def clear(self) -> None:
        self._technologies.clear()
        self._findings.clear()
        self._lessons.clear()
        self._evidence_signatures.clear()
        self._cwe_db.clear()
        self._owasp_db.clear()
        self._cve_db.clear()
        self._finding_index.clear()
        self._similarity_engine.clear()
        self._save_all()
