from __future__ import annotations

import tempfile

import pytest

from framework.knowledge import (
    CVEEntry,
    CWEEntry,
    FindingEntry,
    KnowledgeBase,
    LessonEntry,
    OWASPEntry,
    Severity,
    TechnologyEntry,
)


@pytest.fixture
def temp_data_dir():
    with tempfile.TemporaryDirectory() as tmpdir:
        yield tmpdir


@pytest.fixture
def knowledge_base(temp_data_dir):
    KnowledgeBase.reset_instance()
    kb = KnowledgeBase(data_dir=temp_data_dir)
    yield kb
    KnowledgeBase.reset_instance()


class TestTechnologyEntry:
    def test_create_technology(self) -> None:
        tech = TechnologyEntry(
            tech_id="nginx",
            name="Nginx",
            category="webserver",
            versions=["1.18.0", "1.19.0"],
            vendors=["Nginx Inc."],
        )
        assert tech.tech_id == "nginx"
        assert tech.name == "Nginx"
        assert len(tech.versions) == 2

    def test_technology_to_dict(self) -> None:
        tech = TechnologyEntry(tech_id="test", name="Test", category="test")
        data = tech.to_dict()
        assert data["tech_id"] == "test"
        assert data["name"] == "Test"

    def test_technology_from_dict(self) -> None:
        data = {"tech_id": "test", "name": "Test", "category": "test", "versions": ["1.0"]}
        tech = TechnologyEntry.from_dict(data)
        assert tech.tech_id == "test"
        assert tech.versions == ["1.0"]


class TestFindingEntry:
    def test_create_finding(self) -> None:
        finding = FindingEntry(
            finding_id="finding_1",
            vulnerability_type="XSS",
            target="https://example.com",
            confidence=0.8,
            severity=Severity.HIGH,
            evidence=["<script>alert(1)</script>"],
        )
        assert finding.finding_id == "finding_1"
        assert finding.confidence == 0.8
        assert finding.severity == Severity.HIGH

    def test_finding_content_hash(self) -> None:
        finding1 = FindingEntry(
            finding_id="f1",
            vulnerability_type="XSS",
            target="https://example.com",
            confidence=0.8,
            evidence=["evidence1"],
        )
        finding2 = FindingEntry(
            finding_id="f2",
            vulnerability_type="XSS",
            target="https://example.com",
            confidence=0.8,
            evidence=["evidence1"],
        )
        assert finding1.content_hash == finding2.content_hash

    def test_finding_to_dict_from_dict(self) -> None:
        finding = FindingEntry(
            finding_id="test",
            vulnerability_type="SQLi",
            target="https://test.com",
            confidence=0.9,
        )
        data = finding.to_dict()
        restored = FindingEntry.from_dict(data)
        assert restored.finding_id == finding.finding_id
        assert restored.confidence == finding.confidence


class TestKnowledgeBase:
    def test_add_technology(self, knowledge_base: KnowledgeBase) -> None:
        tech = TechnologyEntry(tech_id="apache", name="Apache", category="webserver")
        knowledge_base.add_technology(tech)
        retrieved = knowledge_base.get_technology("apache")
        assert retrieved is not None
        assert retrieved.name == "Apache"

    def test_search_technologies(self, knowledge_base: KnowledgeBase) -> None:
        tech1 = TechnologyEntry(tech_id="nginx", name="Nginx", category="webserver")
        tech2 = TechnologyEntry(tech_id="apache", name="Apache", category="webserver")
        knowledge_base.add_technology(tech1)
        knowledge_base.add_technology(tech2)

        results = knowledge_base.search_technologies("nginx")
        assert len(results) == 1
        assert results[0].name == "Nginx"

    def test_add_finding(self, knowledge_base: KnowledgeBase) -> None:
        finding = FindingEntry(
            finding_id="finding_1",
            vulnerability_type="XSS",
            target="https://example.com",
            confidence=0.8,
        )
        knowledge_base.add_finding(finding)
        retrieved = knowledge_base.get_finding("finding_1")
        assert retrieved is not None
        assert retrieved.vulnerability_type == "XSS"

    def test_search_findings(self, knowledge_base: KnowledgeBase) -> None:
        finding1 = FindingEntry(
            finding_id="f1",
            vulnerability_type="XSS",
            target="https://example.com",
            confidence=0.8,
            evidence=["script tag"],
        )
        finding2 = FindingEntry(
            finding_id="f2",
            vulnerability_type="SQLi",
            target="https://test.com",
            confidence=0.9,
            evidence=["union select"],
        )
        knowledge_base.add_finding(finding1)
        knowledge_base.add_finding(finding2)

        results = knowledge_base.search_findings("XSS")
        assert len(results) > 0

    def test_find_similar_findings(self, knowledge_base: KnowledgeBase) -> None:
        finding1 = FindingEntry(
            finding_id="f1",
            vulnerability_type="XSS",
            target="https://example.com",
            confidence=0.8,
            evidence=["script tag"],
        )
        finding2 = FindingEntry(
            finding_id="f2",
            vulnerability_type="XSS",
            target="https://example.com",
            confidence=0.7,
            evidence=["script tag"],
        )
        knowledge_base.add_finding(finding1)
        knowledge_base.add_finding(finding2)

        similar = knowledge_base.find_similar_findings(finding1)
        assert len(similar) > 0

    def test_mark_finding_duplicate(self, knowledge_base: KnowledgeBase) -> None:
        finding = FindingEntry(
            finding_id="f1",
            vulnerability_type="XSS",
            target="https://example.com",
            confidence=0.8,
        )
        knowledge_base.add_finding(finding)
        knowledge_base.mark_finding_duplicate("f1")

        retrieved = knowledge_base.get_finding("f1")
        assert retrieved is not None
        assert retrieved.is_duplicate is True

    def test_mark_finding_false_positive(self, knowledge_base: KnowledgeBase) -> None:
        finding = FindingEntry(
            finding_id="f1",
            vulnerability_type="XSS",
            target="https://example.com",
            confidence=0.8,
        )
        knowledge_base.add_finding(finding)
        knowledge_base.mark_finding_false_positive("f1")

        retrieved = knowledge_base.get_finding("f1")
        assert retrieved is not None
        assert retrieved.is_false_positive is True

    def test_add_lesson(self, knowledge_base: KnowledgeBase) -> None:
        lesson = LessonEntry(
            lesson_id="lesson_1",
            title="Always check CORS",
            description="CORS misconfigurations are common",
        )
        knowledge_base.add_lesson(lesson)
        retrieved = knowledge_base.get_lesson("lesson_1")
        assert retrieved is not None
        assert retrieved.title == "Always check CORS"

    def test_add_cwe(self, knowledge_base: KnowledgeBase) -> None:
        cwe = CWEEntry(
            cwe_id="CWE-79",
            name="Cross-site Scripting",
            description="Improper neutralization of input during web page generation",
        )
        knowledge_base.add_cwe(cwe)
        retrieved = knowledge_base.get_cwe("CWE-79")
        assert retrieved is not None
        assert retrieved.name == "Cross-site Scripting"

    def test_add_owasp(self, knowledge_base: KnowledgeBase) -> None:
        owasp = OWASPEntry(
            owasp_id="A03:2021",
            name="Injection",
            category="injection",
        )
        knowledge_base.add_owasp(owasp)
        retrieved = knowledge_base.get_owasp("A03:2021")
        assert retrieved is not None
        assert retrieved.name == "Injection"

    def test_add_cve(self, knowledge_base: KnowledgeBase) -> None:
        cve = CVEEntry(
            cve_id="CVE-2021-44228",
            description="Log4Shell",
            severity=Severity.CRITICAL,
            cvss_score=10.0,
        )
        knowledge_base.add_cve(cve)
        retrieved = knowledge_base.get_cve("CVE-2021-44228")
        assert retrieved is not None
        assert retrieved.cvss_score == 10.0

    def test_get_statistics(self, knowledge_base: KnowledgeBase) -> None:
        tech = TechnologyEntry(tech_id="test", name="Test", category="test")
        knowledge_base.add_technology(tech)

        stats = knowledge_base.get_statistics()
        assert stats["technologies"] == 1
        assert "version" in stats

    def test_export_import(self, knowledge_base: KnowledgeBase, temp_data_dir: str) -> None:
        tech = TechnologyEntry(tech_id="test", name="Test", category="test")
        knowledge_base.add_technology(tech)

        with tempfile.TemporaryDirectory() as export_dir:
            knowledge_base.export_all(export_dir)

            KnowledgeBase.reset_instance()
            new_kb = KnowledgeBase(data_dir=temp_data_dir)
            new_kb.clear()
            new_kb.import_all(export_dir)

            retrieved = new_kb.get_technology("test")
            assert retrieved is not None
            assert retrieved.name == "Test"

    def test_persistence(self, temp_data_dir: str) -> None:
        kb1 = KnowledgeBase(data_dir=temp_data_dir)
        tech = TechnologyEntry(tech_id="persistent", name="Persistent", category="test")
        kb1.add_technology(tech)

        KnowledgeBase.reset_instance()
        kb2 = KnowledgeBase(data_dir=temp_data_dir)
        retrieved = kb2.get_technology("persistent")
        assert retrieved is not None
        assert retrieved.name == "Persistent"

        KnowledgeBase.reset_instance()
