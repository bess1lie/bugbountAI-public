from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any, Optional
from framework.reporter.models import (
    Report,
    ReportFinding,
    ReportMetadata,
    ReportFormat,
)
from framework.reporter.generators import MarkdownGenerator, HTMLGenerator, JSONGenerator
from framework.target_manager.manager import TargetManager
from framework.paths import ensure_parent, get_reports_dir

logger = logging.getLogger(__name__)


def _finding_to_dict(finding: ReportFinding) -> dict[str, Any]:
    return {
        "name": finding.name,
        "title": finding.title,
        "description": finding.description,
        "severity": finding.severity,
        "confidence": finding.confidence,
        "cvss_score": finding.cvss_score,
        "cvss_vector": finding.cvss_vector,
        "cwe_id": finding.cwe_id,
        "target_url": finding.target_url,
        "additional_urls": finding.additional_urls,
        "technique": finding.technique,
        "payload": finding.payload,
        "evidence": finding.evidence,
        "technologies": finding.technologies,
        "impact": {
            "impact": finding.impact.impact,
            "business_risk": finding.impact.business_risk,
            "data_sensitivity_risk": finding.impact.data_sensitivity_risk,
            "industry_risk": finding.impact.industry_risk,
            "severity_justification": finding.impact.severity_justification,
        },
        "reproduction": {
            "steps": finding.reproduction.steps,
            "curl": finding.reproduction.curl,
            "payload": finding.reproduction.payload,
            "target_url": finding.reproduction.target_url,
        },
    }


class Reporter:
    def __init__(
        self, 
        target_manager: Optional[TargetManager] = None
    ) -> None:
        self.tm = target_manager
        self.markdown_generator = MarkdownGenerator()
        self.html_generator = HTMLGenerator()
        self.json_generator = JSONGenerator()
        self._generated_reports: list[Report] = []

    def generate_report(
        self,
        finding: ReportFinding,
        metadata: ReportMetadata | None = None,
        title: str | None = None,
        formats: list[ReportFormat] | None = None,
    ) -> Report:
        if metadata is None:
            metadata = ReportMetadata(
                generated_at=datetime.now(timezone.utc).isoformat(),
                target=finding.target_url,
            )
        if title is None:
            title = finding.title or f"{finding.name} - {finding.target_url}"

        report = Report(
            title=title,
            finding=finding,
            metadata=metadata,
        )

        finding_dict = _finding_to_dict(finding)

        # Integrate Target metadata
        target_info = {}
        if self.tm:
            # Try to find target by URL or ID
            target = None
            all_targets = self.tm.get_all_targets()
            for tid, t in all_targets.items():
                if t.domain == finding.target_url or t.base_url == finding.target_url:
                    target = t
                    break
            
            if target:
                target_info = target.to_dict()

        report_data = {
            "title": title,
            "finding": finding_dict,
            "metadata": {
                **(metadata.__dict__ if metadata else {}),
                "target_metadata": target_info,
            },
        }

        if formats is None:
            formats = list(ReportFormat)

        for fmt in formats:
            if fmt == ReportFormat.MARKDOWN:
                report.raw_content = self.markdown_generator.generate(report_data)
            elif fmt == ReportFormat.HTML:
                report.raw_content = self.html_generator.generate(report_data)
            elif fmt == ReportFormat.JSON:
                report.raw_content = self.json_generator.generate(report_data)
            report.format = fmt

        report.raw_data = report_data
        
        metadata_dict = {
            "pipeline_id": metadata.pipeline_id,
            "session_id": metadata.session_id,
            "target": metadata.target,
            "target_url": metadata.target_url,
            "generated_at": metadata.generated_at,
            "duration_seconds": metadata.duration_seconds,
            "finding_count": metadata.finding_count,
            "framework_version": metadata.framework_version,
            "target_metadata": target_info,
        }
        self._generate_platform_formats(report, finding_dict, metadata_dict)
        self._generated_reports.append(report)
        return report

    def _generate_platform_formats(
        self,
        report: Report,
        finding_dict: dict[str, Any],
        metadata_dict: dict[str, Any],
    ) -> None:
        report_data = {
            "title": report.title,
            "finding": finding_dict,
            "metadata": metadata_dict,
        }
        from framework.reporter.templates import format_for_platform

        for platform in ["hackerone", "bugcrowd", "intigriti", None]:
            fmt_data = format_for_platform(report_data, platform)
            body = fmt_data.get("body", "")

            if platform is None or platform == "hackerone":
                report.platform_formats.hackerone = body
            if platform is None or platform == "bugcrowd":
                report.platform_formats.bugcrowd = body
            if platform is None or platform == "intigriti":
                report.platform_formats.intigriti = body
            if platform is None:
                report.platform_formats.generic = body

    def export_report(
        self,
        report: Report,
        fmt: ReportFormat = ReportFormat.MARKDOWN,
    ) -> str:
        if fmt == ReportFormat.MARKDOWN:
            return self.markdown_generator.generate(report.raw_data)
        elif fmt == ReportFormat.HTML:
            return self.html_generator.generate(report.raw_data)
        elif fmt == ReportFormat.JSON:
            return self.json_generator.generate(report.raw_data)
        msg = f"Unsupported format: {fmt}"
        raise ValueError(msg)

    def save_report(
        self,
        report: Report,
        filepath: str,
        fmt: ReportFormat | None = None,
    ) -> str:
        if fmt is None:
            fmt = report.format
        content = self.export_report(report, fmt)
        with open(filepath, "w") as f:
            f.write(content)
        logger.info("Report saved to %s", filepath)
        return filepath

    def get_last_report(self) -> Report | None:
        if self._generated_reports:
            return self._generated_reports[-1]
        return None

    def generate(self, format_str: str = "markdown") -> str:
        fmt_map = {"markdown": ReportFormat.MARKDOWN, "html": ReportFormat.HTML, "json": ReportFormat.JSON}
        fmt = fmt_map.get(format_str.lower(), ReportFormat.MARKDOWN)
        if not self._generated_reports:
            return ""
        report = self._generated_reports[-1]
        ext_map = {ReportFormat.MARKDOWN: ".md", ReportFormat.HTML: ".html", ReportFormat.JSON: ".json"}
        ext = ext_map.get(fmt, ".md")
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        tmp = str(ensure_parent(
            get_reports_dir() / f"report_{timestamp}_{id(report)}{ext}"
        ))
        with open(tmp, "w") as f:
            f.write(self.export_report(report, fmt))
        return tmp

    def get_all_reports(self) -> list[Report]:
        return list(self._generated_reports)

    def clear_reports(self) -> None:
        self._generated_reports.clear()
