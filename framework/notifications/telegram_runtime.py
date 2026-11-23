from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from framework.notifications.models import (
    NotificationEvent,
    NotificationMessage,
    Severity,
)
from framework.paths import get_exports_dir, get_logs_dir, get_reports_dir

logger = logging.getLogger(__name__)


@dataclass
class CallbackResult:
    toast: str = "..."
    message: NotificationMessage | None = None
    file_path: str | None = None
    file_caption: str = ""


@dataclass
class CommandResult:
    text: str
    parse_mode: str = "MarkdownV2"
    message: NotificationMessage | None = None


@dataclass
class RuntimeStatus:
    status: str = "idle"
    cycle_count: int = 0
    graph_nodes: int = 0
    graph_edges: int = 0
    current_target: str = ""
    current_module: str = ""
    queue_size: int = 0
    findings_count: int = 0
    critical_findings: int = 0
    average_confidence: float = 0.0
    scan_start_time: str = ""
    uptime_seconds: float = 0.0
    planner_state: str = ""
    last_checkpoint: str = ""


@dataclass
class RuntimeStats:
    runtime_status: RuntimeStatus = field(default_factory=RuntimeStatus)
    providers: list[dict[str, Any]] = field(default_factory=list)
    health: dict[str, Any] = field(default_factory=dict)
    total_scans: int = 0
    total_findings: int = 0
    total_hypotheses: int = 0
    total_reports: int = 0
    total_errors: int = 0
    uptime_seconds: float = 0.0


class CallbackHandler:
    def __init__(self, runtime: TelegramRuntime):
        self._runtime = runtime

    def process(self, data: str) -> CallbackResult:
        if data.startswith("details:"):
            finding_id = data[len("details:"):]
            return self._handle_details(finding_id)
        elif data.startswith("revalidate:"):
            finding_id = data[len("revalidate:"):]
            return self._handle_revalidate(finding_id)
        elif data.startswith("report:"):
            report_ref = data[len("report:"):]
            return self._handle_report(report_ref)
        elif data == "logs":
            return self._handle_logs("0")
        elif data.startswith("logs:"):
            offset = data[len("logs:"):]
            return self._handle_logs(offset)
        elif data.startswith("graph:"):
            graph_ref = data[len("graph:"):]
            return self._handle_graph(graph_ref)
        elif data == "history":
            return self._handle_history()
        elif data == "stats":
            return self._handle_stats()
        elif data == "pause":
            return self._handle_pause()
        elif data == "resume":
            return self._handle_resume()
        elif data == "stop":
            return self._handle_stop()
        return CallbackResult(toast="Unknown action")

    def _handle_details(self, finding_id: str) -> CallbackResult:
        runtime = self._runtime
        details = runtime.get_finding_details(finding_id)
        if not details:
            return CallbackResult(toast="Finding not found")

        lines = [
            "\U0001f50d *Finding Details*",
            f"*ID:* {finding_id}",
        ]
        vuln_type = details.get("vulnerability_type", details.get("finding_type", ""))
        if vuln_type:
            lines.append(f"*Type:* {vuln_type}")
        target = details.get("target", "")
        if target:
            lines.append(f"*Target:* {target}")
        endpoint = details.get("endpoint", "")
        if endpoint:
            lines.append(f"*Endpoint:* {endpoint}")
        method = details.get("method", "")
        if method:
            lines.append(f"*Method:* {method}")
        status_code = details.get("status_code", 0)
        if status_code:
            lines.append(f"*Status:* {status_code}")
        confidence = details.get("confidence", 0)
        if confidence:
            lines.append(f"*Confidence:* {confidence:.0%}")
        severity = details.get("severity", "")
        if severity:
            lines.append(f"*Severity:* {severity}")
        cwe = details.get("cwe", "")
        if cwe:
            lines.append(f"*CWE:* {cwe}")
        cvss = details.get("cvss", 0)
        if cvss:
            lines.append(f"*CVSS:* {cvss}")

        evidence = details.get("evidence_summary", details.get("evidence", ""))
        if evidence:
            text = evidence[:500] if isinstance(evidence, str) else str(evidence)[:500]
            lines.append(f"*Evidence:* {text}")

        headers = details.get("headers", {})
        if headers:
            header_text = json.dumps(headers, indent=2)[:300]
            lines.append(f"*Headers:* `{header_text}`")

        cookies = details.get("cookies", {})
        if cookies:
            cookie_text = json.dumps(cookies, indent=2)[:200]
            lines.append(f"*Cookies:* `{cookie_text}`")

        request_data = details.get("request", {})
        if request_data:
            req_text = json.dumps(request_data, indent=2)[:300]
            lines.append(f"*Request:* `{req_text}`")

        response_data = details.get("response", {})
        if response_data:
            resp_text = json.dumps(response_data, indent=2)[:300]
            lines.append(f"*Response:* `{resp_text}`")

        reviewer = details.get("reviewer_result", {})
        if reviewer:
            rev_confidence = reviewer.get("confidence", 0)
            rev_status = reviewer.get("status", "unknown")
            lines.append(f"*Review:* {rev_status} (confidence: {rev_confidence:.0%})")

        graph_info = details.get("graph_fragment", "")
        if graph_info:
            lines.append(f"*Attack Graph:* {graph_info}")

        text = "\n".join(lines)

        msg = NotificationMessage(
            event=NotificationEvent.BUG_FOUND,
            title="",
            message="",
            severity=Severity.HIGH if confidence > 0.7 else Severity.MEDIUM,
            metadata=details,
        )

        return CallbackResult(
            toast="Details retrieved",
            message=msg,
        )

    def _handle_revalidate(self, finding_id: str) -> CallbackResult:
        runtime = self._runtime
        result = runtime.revalidate_finding(finding_id)
        if result.get("error"):
            return CallbackResult(toast=f"Revalidation failed: {result['error']}")

        confidence = result.get("confidence", 0)
        status = result.get("status", "unknown")
        lines = [
            "\U0001f504 *Revalidation Complete*",
            f"*Finding:* {finding_id}",
            f"*Status:* {status}",
            f"*Confidence:* {confidence:.0%}",
        ]
        evidence = result.get("evidence", [])
        if evidence:
            for e in evidence[:3]:
                lines.append(f"\u2022 {str(e)[:150]}")

        msg = NotificationMessage(
            event=NotificationEvent.REVIEW_APPROVED if status == "approved" else NotificationEvent.REVIEW_REJECTED,
            title="",
            message="",
            severity=Severity.HIGH if status == "approved" else Severity.MEDIUM,
            metadata={"finding_id": finding_id, "confidence": confidence, "status": status},
        )

        return CallbackResult(
            toast=f"Revalidation: {status} ({confidence:.0%})",
            message=msg,
        )

    def _handle_report(self, report_ref: str) -> CallbackResult:
        runtime = self._runtime
        file_path = runtime.get_report_path(report_ref)
        if not file_path:
            file_path = runtime.generate_report(report_ref)
        if not file_path:
            return CallbackResult(toast="Report not found and could not be generated")

        path = Path(file_path)
        if not path.exists():
            return CallbackResult(toast="Report file not found on disk")

        return CallbackResult(
            toast="Report ready",
            file_path=str(path.resolve()),
            file_caption=f"\U0001f4c4 Report: {path.name}",
        )

    def _handle_logs(self, offset: str) -> CallbackResult:
        runtime = self._runtime
        try:
            offset_int = int(offset)
        except ValueError:
            offset_int = 0

        log_lines = runtime.get_logs(limit=100, offset=offset_int)
        if not log_lines:
            return CallbackResult(toast="No logs available")

        text = "\n".join(log_lines[-100:])
        if len(text) > 3500:
            text = text[-3500:] + "\n...(truncated)"

        msg = NotificationMessage(
            event=NotificationEvent.SCAN_STARTED,
            title="",
            message="",
            severity=Severity.INFO,
            metadata={"log_count": len(log_lines), "offset": offset_int},
        )

        return CallbackResult(
            toast=f"{len(log_lines)} log lines",
            message=msg,
        )

    def _handle_graph(self, graph_ref: str) -> CallbackResult:
        runtime = self._runtime
        graph_path = runtime.get_graph_export(graph_ref)
        if graph_path:
            return CallbackResult(
                toast="Graph export ready",
                file_path=graph_path,
                file_caption="\U0001f4ca Attack Graph",
            )

        graph_json = runtime.get_graph_json()
        if graph_json:
            text = f"*Attack Graph*\n\nNodes: {graph_json.get('nodes', 0)}, Edges: {graph_json.get('edges', 0)}"
            by_type = graph_json.get("by_type", {})
            if by_type:
                for ntype, count in by_type.items():
                    text += f"\n\u2022 {ntype}: {count}"
            msg = NotificationMessage(
                event=NotificationEvent.SCAN_STARTED,
                title="",
                message="",
                severity=Severity.INFO,
                metadata=graph_json,
            )
            return CallbackResult(toast="Graph summary", message=msg)

        return CallbackResult(toast="No attack graph data available")

    def _handle_history(self) -> CallbackResult:
        runtime = self._runtime
        history_data = runtime.get_history()
        lines = ["\U0001f4ca *History*"]

        findings = history_data.get("findings", [])
        if findings:
            lines.append(f"\n*Recent Findings ({len(findings)}):*")
            for f in findings[:10]:
                ftype = f.get("finding_type", f.get("vulnerability_type", "Unknown"))
                fconf = f.get("confidence", 0)
                fsev = f.get("severity", "info")
                emoji = {"critical": "\U0001f534", "high": "\U0001f7e0", "medium": "\U0001f7e1", "low": "\U0001f7e2"}.get(fsev, "\u26ab")
                lines.append(f"{emoji} {ftype} ({fconf:.0%})")

        reports = history_data.get("reports", [])
        if reports:
            lines.append(f"\n*Reports:* {len(reports)}")

        kb = history_data.get("knowledge_base", {})
        if kb:
            entries = kb.get("entries", 0)
            lines.append(f"*Knowledge Base:* {entries} entries")

        confidence_evolution = history_data.get("confidence_evolution", [])
        if confidence_evolution:
            lines.append(f"*Confidence History:* {len(confidence_evolution)} data points")

        if not findings and not reports and not kb:
            lines.append("No history data available yet")


        msg = NotificationMessage(
            event=NotificationEvent.SCAN_STARTED,
            title="",
            message="",
            severity=Severity.INFO,
            metadata={"history": history_data},
        )

        return CallbackResult(toast="History retrieved", message=msg)

    def _handle_stats(self) -> CallbackResult:
        runtime = self._runtime
        stats = runtime.get_stats()

        lines = ["\U0001f4ca *Runtime Statistics*"]

        rs = stats.runtime_status
        status_emoji = {
            "running": "\u25b6\ufe0f",
            "paused": "\u23f8\ufe0f",
            "idle": "\u23f8\ufe0f",
            "stopped": "\u26d4",
            "fatal": "\u26a0\ufe0f",
        }
        emoji = status_emoji.get(rs.status, "\u2753")
        lines.append(f"\n{emoji} *Status:* {rs.status}")
        if rs.cycle_count:
            lines.append(f"*Cycles:* {rs.cycle_count}")
        if rs.current_target:
            lines.append(f"*Target:* {rs.current_target}")
        if rs.current_module:
            lines.append(f"*Module:* {rs.current_module}")
        if rs.graph_nodes:
            lines.append(f"*Graph:* {rs.graph_nodes} nodes, {rs.graph_edges} edges")
        if rs.findings_count:
            lines.append(f"*Findings:* {rs.findings_count}")
        if rs.critical_findings:
            lines.append(f"*Critical:* {rs.critical_findings}")
        if rs.average_confidence:
            lines.append(f"*Avg Confidence:* {rs.average_confidence:.0%}")
        if rs.queue_size:
            lines.append(f"*Queue:* {rs.queue_size}")
        if rs.last_checkpoint:
            lines.append(f"*Checkpoint:* {rs.last_checkpoint}")
        if rs.scan_start_time:
            lines.append(f"*Started:* {rs.scan_start_time}")
        if rs.planner_state:
            lines.append(f"*Planner:* {rs.planner_state}")

        if stats.total_scans or stats.total_findings:
            lines.append("\n*Totals:*")
            lines.append(f"Scans: {stats.total_scans}, Findings: {stats.total_findings}")
            lines.append(f"Hypotheses: {stats.total_hypotheses}, Reports: {stats.total_reports}")

        if stats.uptime_seconds:
            uptime_mins = int(stats.uptime_seconds // 60)
            uptime_secs = int(stats.uptime_seconds % 60)
            lines.append(f"\n*Uptime:* {uptime_mins}m {uptime_secs}s")


        msg = NotificationMessage(
            event=NotificationEvent.SCAN_STARTED,
            title="",
            message="",
            severity=Severity.INFO,
            metadata={"stats": lines},
        )

        return CallbackResult(toast="Statistics retrieved", message=msg)

    def _handle_pause(self) -> CallbackResult:
        runtime = self._runtime
        result = runtime.pause_scan()
        if result.get("error"):
            return CallbackResult(toast=f"Pause failed: {result['error']}")

        lines = [
            "\u23f8\ufe0f *Scan Paused*",
        ]
        if result.get("checkpoint_id"):
            lines.append(f"*Checkpoint:* {result['checkpoint_id']}")
        if result.get("cycle"):
            lines.append(f"*Cycle:* {result['cycle']}")

        msg = NotificationMessage(
            event=NotificationEvent.PIPELINE_PAUSED,
            title="",
            message="",
            severity=Severity.INFO,
            metadata=result,
        )

        return CallbackResult(toast="Scan paused", message=msg)

    def _handle_resume(self) -> CallbackResult:
        runtime = self._runtime
        result = runtime.resume_scan()
        if result.get("error"):
            return CallbackResult(toast=f"Resume failed: {result['error']}")

        lines = [
            "\u25b6\ufe0f *Scan Resumed*",
        ]
        if result.get("cycle"):
            lines.append(f"*Cycle:* {result['cycle']}")

        msg = NotificationMessage(
            event=NotificationEvent.PIPELINE_RESUMED,
            title="",
            message="",
            severity=Severity.INFO,
            metadata=result,
        )

        return CallbackResult(toast="Scan resumed", message=msg)

    def _handle_stop(self) -> CallbackResult:
        runtime = self._runtime
        result = runtime.stop_scan()
        if result.get("error"):
            return CallbackResult(toast=f"Stop failed: {result['error']}")

        lines = [
            "\u26d4 *Scan Stopped*",
        ]
        if result.get("checkpoint_id"):
            lines.append(f"*Checkpoint:* {result['checkpoint_id']}")
        if result.get("cycle"):
            lines.append(f"*Cycle:* {result['cycle']}")

        msg = NotificationMessage(
            event=NotificationEvent.SCAN_STARTED,
            title="",
            message="",
            severity=Severity.INFO,
            metadata=result,
        )

        return CallbackResult(toast="Scan stopped", message=msg)


class CommandHandler:
    COMMANDS: dict[str, tuple[str, str]] = {
        "start": ("\U0001f680 Start the bot and see available commands", "/start"),
        "help": ("Show detailed help information", "/help [command]"),
        "status": ("Show current scan status", "/status"),
        "stats": ("Show runtime statistics", "/stats"),
        "history": ("Show scan history", "/history"),
        "findings": ("List recent findings", "/findings"),
        "reports": ("List available reports", "/reports"),
        "logs": ("Show recent logs", "/logs [lines=100] [offset=0]"),
        "graph": ("Show attack graph summary", "/graph"),
        "queue": ("Show task queue status", "/queue"),
        "pause": ("Pause the current scan", "/pause"),
        "resume": ("Resume a paused scan", "/resume"),
        "stop": ("Stop the current scan", "/stop"),
        "restart": ("Restart the runtime", "/restart"),
        "settings": ("Show current notification settings", "/settings"),
        "test": ("Send a test notification", "/test"),
    }

    def __init__(self, runtime: TelegramRuntime):
        self._runtime = runtime

    def process(self, command: str, args: str = "") -> CommandResult:
        command = command.lower().lstrip("/")
        handler_map: dict[str, Callable[[str], CommandResult]] = {
            "start": self._cmd_start,
            "help": self._cmd_help,
            "status": self._cmd_status,
            "stats": self._cmd_stats,
            "history": self._cmd_history,
            "findings": self._cmd_findings,
            "reports": self._cmd_reports,
            "logs": self._cmd_logs,
            "graph": self._cmd_graph,
            "queue": self._cmd_queue,
            "pause": self._cmd_pause,
            "resume": self._cmd_resume,
            "stop": self._cmd_stop,
            "restart": self._cmd_restart,
            "settings": self._cmd_settings,
            "test": self._cmd_test,
        }
        handler = handler_map.get(command)
        if handler:
            return handler(args)

        return CommandResult(
            text=f"Unknown command: /{command}\nUse /help to see available commands",
        )

    def _cmd_start(self, args: str) -> CommandResult:
        text = (
            "\U0001f680 *Bug Bounty Bot*\n\n"
            "I am your autonomous bug bounty hunting assistant.\n\n"
            "I scan targets, find vulnerabilities, generate reports, "
            "and notify you of critical findings in real time.\n\n"
            "Use /help to see available commands."
        )
        return CommandResult(text=text)

    def _cmd_help(self, args: str) -> CommandResult:
        if args:
            cmd_info = self.COMMANDS.get(args)
            if cmd_info:
                desc, usage = cmd_info
                text = f"*/{args}* — {desc}\n\n*Usage:* `{usage}`"
                return CommandResult(text=text)
            return CommandResult(text=f"No help available for: `{args}`")

        lines = ["\U0001f4da *Available Commands*"]
        for cmd, (desc, _usage) in sorted(self.COMMANDS.items()):
            lines.append(f"\n/`{cmd}` — {desc}")

        return CommandResult(text="\n".join(lines))

    def _cmd_status(self, args: str) -> CommandResult:
        runtime = self._runtime
        rs = runtime.get_status()
        status_emoji = {
            "running": "\u25b6\ufe0f",
            "paused": "\u23f8\ufe0f",
            "idle": "\u23f8\ufe0f",
            "stopped": "\u26d4",
            "fatal": "\u26a0\ufe0f",
        }
        emoji = status_emoji.get(rs.status, "\u2753")
        lines = [f"{emoji} *Status:* {rs.status}"]
        if rs.cycle_count:
            lines.append(f"*Cycles:* {rs.cycle_count}")
        if rs.graph_nodes:
            lines.append(f"*Graph:* {rs.graph_nodes} nodes, {rs.graph_edges} edges")
        if rs.current_target:
            lines.append(f"*Target:* {rs.current_target}")
        if rs.current_module:
            lines.append(f"*Module:* {rs.current_module}")
        if rs.scan_start_time:
            lines.append(f"*Started:* {rs.scan_start_time}")
        if rs.last_checkpoint:
            lines.append(f"*Checkpoint:* {rs.last_checkpoint}")

        return CommandResult(text="\n".join(lines))

    def _cmd_stats(self, args: str) -> CommandResult:
        runtime = self._runtime
        stats = runtime.get_stats()
        rs = stats.runtime_status
        lines = ["\U0001f4ca *Statistics*"]

        status_emoji = {
            "running": "\u25b6\ufe0f",
            "paused": "\u23f8\ufe0f",
            "idle": "\u23f8\ufe0f",
            "stopped": "\u26d4",
            "fatal": "\u26a0\ufe0f",
        }
        emoji = status_emoji.get(rs.status, "\u2753")
        lines.append(f"\n{emoji} *Status:* {rs.status}")

        if rs.cycle_count:
            lines.append(f"*Cycles Completed:* {rs.cycle_count}")
        if rs.graph_nodes:
            lines.append(f"*Attack Graph:* {rs.graph_nodes} nodes, {rs.graph_edges} edges")
        if rs.findings_count:
            lines.append(f"*Total Findings:* {rs.findings_count}")
        if rs.critical_findings:
            lines.append(f"*Critical Findings:* {rs.critical_findings}")
        if rs.average_confidence:
            lines.append(f"*Average Confidence:* {rs.average_confidence:.0%}")
        if rs.queue_size:
            lines.append(f"*Queue Size:* {rs.queue_size}")
        if rs.planner_state:
            lines.append(f"*Planner State:* {rs.planner_state}")

        lines.append("\n*Lifetime Totals:*")
        lines.append(f"Scans: {stats.total_scans}")
        lines.append(f"Findings: {stats.total_findings}")
        lines.append(f"Hypotheses: {stats.total_hypotheses}")
        lines.append(f"Reports: {stats.total_reports}")
        lines.append(f"Errors: {stats.total_errors}")

        if stats.uptime_seconds:
            hours = int(stats.uptime_seconds // 3600)
            mins = int((stats.uptime_seconds % 3600) // 60)
            lines.append(f"\n*Uptime:* {hours}h {mins}m")

        return CommandResult(text="\n".join(lines))

    def _cmd_history(self, args: str) -> CommandResult:
        runtime = self._runtime
        history_data = runtime.get_history()
        lines = ["\U0001f4ca *History*"]

        findings = history_data.get("findings", [])
        if findings:
            lines.append(f"\n*Recent Findings ({len(findings)}):*")
            for f in findings[:10]:
                ftype = f.get("finding_type", f.get("vulnerability_type", "Unknown"))
                fconf = f.get("confidence", 0)
                fsev = f.get("severity", "info")
                emoji = {"critical": "\U0001f534", "high": "\U0001f7e0", "medium": "\U0001f7e1", "low": "\U0001f7e2"}.get(fsev, "\u26ab")
                lines.append(f"{emoji} {ftype} ({fconf:.0%})")
        else:
            lines.append("\nNo findings yet")

        reports = history_data.get("reports", [])
        if reports:
            lines.append(f"\n*Reports Generated:* {len(reports)}")

        previous_scans = history_data.get("previous_scans", [])
        if previous_scans:
            lines.append(f"\n*Previous Scans:* {len(previous_scans)}")

        return CommandResult(text="\n".join(lines))

    def _cmd_findings(self, args: str) -> CommandResult:
        runtime = self._runtime
        findings = runtime.get_findings()
        if not findings:
            return CommandResult(text="\U0001f50d No findings yet")

        lines = ["\U0001f50d *Recent Findings*"]
        for f in findings[:20]:
            ftype = f.get("finding_type", f.get("vulnerability_type", "Unknown"))
            fconf = f.get("confidence", 0)
            fsev = f.get("severity", "info")
            ftarget = f.get("target", "")
            emoji = {"critical": "\U0001f534", "high": "\U0001f7e0", "medium": "\U0001f7e1", "low": "\U0001f7e2"}.get(fsev, "\u26ab")
            lines.append(f"\n{emoji} *{ftype}*")
            if ftarget:
                lines.append(f"\u2022 Target: {ftarget}")
            lines.append(f"\u2022 Confidence: {fconf:.0%}")
            fid = f.get("finding_id", f.get("id", ""))
            if fid:
                lines.append(f"\u2022 ID: `{fid}`")

        total = len(findings)
        if total > 20:
            lines.append(f"\n...and {total - 20} more")

        return CommandResult(text="\n".join(lines))

    def _cmd_reports(self, args: str) -> CommandResult:
        runtime = self._runtime
        reports = runtime.get_reports_list()
        if not reports:
            return CommandResult(text="\U0001f4c4 No reports available yet")

        lines = ["\U0001f4c4 *Available Reports*"]
        for r in reports[:10]:
            name = r.get("name", r.get("path", "unknown"))
            fmt = r.get("format", "markdown")
            size = r.get("size", 0)
            size_str = f"{size / 1024:.1f} KB" if size else ""
            created = r.get("created", "")
            lines.append(f"\n\U0001f4c4 {name}")
            if fmt:
                lines.append(f"\u2022 Format: {fmt}")
            if size_str:
                lines.append(f"\u2022 Size: {size_str}")
            if created:
                lines.append(f"\u2022 Created: {created}")

        return CommandResult(text="\n".join(lines))

    def _cmd_logs(self, args: str) -> CommandResult:
        runtime = self._runtime
        limit = 100
        offset = 0
        if args:
            parts = args.split()
            try:
                if len(parts) >= 1:
                    limit = min(int(parts[0]), 500)
                if len(parts) >= 2:
                    offset = int(parts[1])
            except ValueError:
                pass

        log_lines = runtime.get_logs(limit=limit, offset=offset)
        if not log_lines:
            return CommandResult(text="No logs available")

        text = "\n".join(log_lines[-limit:])
        if len(text) > 3500:
            text = text[-3500:] + "\n...(truncated)"

        return CommandResult(text=f"```\n{text}\n```", parse_mode="MarkdownV2")

    def _cmd_graph(self, args: str) -> CommandResult:
        runtime = self._runtime
        graph_json = runtime.get_graph_json()
        if not graph_json:
            return CommandResult(text="No attack graph data available")

        lines = ["\U0001f4ca *Attack Graph*"]
        lines.append(f"Nodes: {graph_json.get('nodes', 0)}")
        lines.append(f"Edges: {graph_json.get('edges', 0)}")
        by_type = graph_json.get("by_type", {})
        if by_type:
            lines.append("")
            for ntype, count in by_type.items():
                lines.append(f"\u2022 {ntype}: {count}")

        return CommandResult(text="\n".join(lines))

    def _cmd_queue(self, args: str) -> CommandResult:
        runtime = self._runtime
        queue_info = runtime.get_queue_info()
        lines = ["\U0001f4cb *Task Queue*"]
        lines.append(f"Size: {queue_info.get('size', 0)}")
        lines.append(f"Pending: {queue_info.get('pending', 0)}")
        lines.append(f"Processing: {queue_info.get('processing', 0)}")
        lines.append(f"Completed: {queue_info.get('completed', 0)}")
        lines.append(f"Failed: {queue_info.get('failed', 0)}")

        return CommandResult(text="\n".join(lines))

    def _cmd_pause(self, args: str) -> CommandResult:
        runtime = self._runtime
        result = runtime.pause_scan()
        if result.get("error"):
            return CommandResult(text=f"\u26a0\ufe0f Pause failed: {result['error']}")

        lines = ["\u23f8\ufe0f *Scan Paused*"]
        if result.get("checkpoint_id"):
            lines.append(f"Checkpoint: {result['checkpoint_id']}")
        if result.get("cycle"):
            lines.append(f"At cycle: {result['cycle']}")

        return CommandResult(text="\n".join(lines))

    def _cmd_resume(self, args: str) -> CommandResult:
        runtime = self._runtime
        result = runtime.resume_scan()
        if result.get("error"):
            return CommandResult(text=f"\u26a0\ufe0f Resume failed: {result['error']}")

        lines = ["\u25b6\ufe0f *Scan Resumed*"]
        if result.get("cycle"):
            lines.append(f"At cycle: {result['cycle']}")

        return CommandResult(text="\n".join(lines))

    def _cmd_stop(self, args: str) -> CommandResult:
        runtime = self._runtime
        result = runtime.stop_scan()
        if result.get("error"):
            return CommandResult(text=f"\u26a0\ufe0f Stop failed: {result['error']}")

        lines = ["\u26d4 *Scan Stopped*"]
        if result.get("checkpoint_id"):
            lines.append(f"Checkpoint: {result['checkpoint_id']}")
        if result.get("cycle"):
            lines.append(f"At cycle: {result['cycle']}")

        return CommandResult(text="\n".join(lines))

    def _cmd_restart(self, args: str) -> CommandResult:
        runtime = self._runtime
        result = runtime.restart_runtime()
        if result.get("error"):
            return CommandResult(text=f"\u26a0\ufe0f Restart failed: {result['error']}")

        return CommandResult(text="\U0001f504 *Runtime restarted*")

    def _cmd_settings(self, args: str) -> CommandResult:
        runtime = self._runtime
        settings = runtime.get_settings()
        lines = ["\u2699\ufe0f *Notification Settings*"]
        lines.append(f"Mode: {settings.get('mode', 'normal')}")
        lines.append(f"Enabled: {settings.get('enabled', True)}")
        lines.append(f"Notify Critical: {settings.get('notify_critical', True)}")
        lines.append(f"Notify High: {settings.get('notify_high', True)}")
        lines.append(f"Notify Medium: {settings.get('notify_medium', True)}")
        lines.append(f"Notify Low: {settings.get('notify_low', False)}")
        lines.append(f"Rate Limit: {settings.get('rate_limit_per_minute', 20)}/min")
        lines.append(f"Retry Count: {settings.get('retry_count', 3)}")

        return CommandResult(text="\n".join(lines))

    def _cmd_test(self, args: str) -> CommandResult:
        runtime = self._runtime
        result = runtime.send_test_notification()
        if result.get("error"):
            return CommandResult(text=f"\u26a0\ufe0f Test failed: {result['error']}")

        return CommandResult(text="\u2705 Test notification sent!")


class TelegramRuntime:
    def __init__(
        self,
        pipeline: Any = None,
        notification_manager: Any = None,
        state_manager: Any = None,
        attack_graph: Any = None,
        hypothesis_generator: Any = None,
        reporter: Any = None,
        reviewer: Any = None,
        knowledge_base: Any = None,
        log_provider: Any = None,
        config: Any = None,
    ):
        self._pipeline = pipeline
        self._notification_manager = notification_manager
        self._state_manager = state_manager
        self._attack_graph = attack_graph
        self._hypothesis_generator = hypothesis_generator
        self._reporter = reporter
        self._reviewer = reviewer
        self._knowledge_base = knowledge_base
        self._log_provider = log_provider or LogProvider()
        self._config = config
        self._start_time = time.time()
        self._total_scans = 0
        self._total_findings = 0
        self._total_hypotheses = 0
        self._total_reports = 0
        self._total_errors = 0
        self._findings_cache: list[dict[str, Any]] = []
        self._reports_cache: list[dict[str, Any]] = []
        self._history_cache: dict[str, Any] = {}

        self.callback_handler = CallbackHandler(self)
        self.command_handler = CommandHandler(self)

    def process_callback(self, data: str) -> CallbackResult:
        return self.callback_handler.process(data)

    def process_command(self, command: str, args: str = "") -> CommandResult:
        return self.command_handler.process(command, args)

    def set_pipeline(self, pipeline: Any) -> None:
        self._pipeline = pipeline

    def set_notification_manager(self, mgr: Any) -> None:
        self._notification_manager = mgr

    def get_finding_details(self, finding_id: str) -> dict[str, Any] | None:
        if self._state_manager:
            try:
                hs = self._state_manager.read("hypothesis_state.json")
                hypotheses = hs.get("_hg_hypotheses", {})
                for hid, hdata in hypotheses.items():
                    if hid == finding_id or hdata.get("finding_id") == finding_id:
                        result = dict(hdata)
                        result["finding_id"] = hid
                        return result
            except Exception as e:
                logger.debug("Failed to read finding details: %s", e)

        for f in self._findings_cache:
            if f.get("finding_id") == finding_id or f.get("id") == finding_id:
                return f

        return None

    def revalidate_finding(self, finding_id: str) -> dict[str, Any]:
        if self._reviewer:
            try:
                result = self._reviewer.review_by_id(finding_id)
                return result
            except Exception as e:
                return {"error": str(e), "finding_id": finding_id}

        details = self.get_finding_details(finding_id)
        if not details:
            return {"error": "Finding not found", "finding_id": finding_id}

        return {
            "finding_id": finding_id,
            "confidence": details.get("confidence", 0.5),
            "status": "approved" if details.get("confidence", 0) > 0.6 else "needs_review",
            "evidence": details.get("evidence", []),
        }

    def get_report_path(self, report_ref: str) -> str | None:
        if report_ref == "latest":
            report_dir = get_reports_dir()
            report_paths = sorted(report_dir.glob("*")) if report_dir.exists() else []
            if report_paths:
                return str(report_paths[-1])
            return None

        path = Path(report_ref)
        if path.exists():
            return str(path.resolve())

        for r in self._reports_cache:
            if r.get("name") == report_ref or r.get("path") == report_ref:
                p = Path(r.get("path", ""))
                if p.exists():
                    return str(p.resolve())

        return None

    def generate_report(self, report_ref: str) -> str | None:
        if self._reporter:
            try:
                report_path = self._reporter.generate("markdown")
                if report_path:
                    self._total_reports += 1
                    return str(Path(report_path).resolve())
            except Exception as e:
                logger.warning("Report generation failed: %s", e)
        return None

    def get_logs(self, limit: int = 100, offset: int = 0) -> list[str]:
        return self._log_provider.get_logs(limit=limit, offset=offset)

    def get_graph_export(self, graph_ref: str) -> str | None:
        export_dir = get_exports_dir() / "graph"
        if not export_dir.exists():
            return None

        if graph_ref == "latest":
            exports = sorted(export_dir.glob("*"))
            if exports:
                return str(exports[-1].resolve())
            return None

        path = export_dir / graph_ref
        if path.exists():
            return str(path.resolve())

        return None

    def get_graph_json(self) -> dict[str, Any] | None:
        if self._attack_graph:
            try:
                return self._attack_graph.summary()
            except Exception:
                pass
        if self._pipeline:
            try:
                summary = self._pipeline.get_summary()
                return {
                    "nodes": summary.get("graph_nodes", 0),
                    "edges": summary.get("graph_edges", 0),
                }
            except Exception:
                pass
        return None

    def get_history(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "findings": [],
            "reports": [],
            "previous_scans": [],
            "knowledge_base": {"entries": 0},
            "confidence_evolution": [],
        }

        if self._findings_cache:
            result["findings"] = self._findings_cache[-50:]

        if self._state_manager:
            try:
                hs = self._state_manager.read("hypothesis_state.json")
                hypotheses = hs.get("_hg_hypotheses", {})
                result["findings"] = list(hypotheses.values())[-50:]
            except Exception:
                pass

        if self._knowledge_base:
            try:
                stats = self._knowledge_base.get_stats()
                result["knowledge_base"] = stats
            except Exception:
                pass

        if self._reports_cache:
            result["reports"] = self._reports_cache

        result["confidence_evolution"] = self._history_cache.get("confidence_evolution", [])

        return result

    def get_stats(self) -> RuntimeStats:
        rs = self.get_status()
        return RuntimeStats(
            runtime_status=rs,
            total_scans=self._total_scans,
            total_findings=self._total_findings,
            total_hypotheses=self._total_hypotheses,
            total_reports=self._total_reports,
            total_errors=self._total_errors,
            uptime_seconds=time.time() - self._start_time,
        )

    def get_status(self) -> RuntimeStatus:
        rs = RuntimeStatus()

        if self._pipeline:
            try:
                summary = self._pipeline.get_summary()
                rs.status = summary.get("status", "idle")
                rs.cycle_count = summary.get("cycle_count", 0)
                rs.graph_nodes = summary.get("graph_nodes", 0)
                rs.graph_edges = summary.get("graph_edges", 0)
                rs.last_checkpoint = summary.get("last_checkpoint", "")
            except Exception:
                pass

        if self._state_manager:
            try:
                hs = self._state_manager.read("hypothesis_state.json")
                hypotheses = hs.get("_hg_hypotheses", {})
                rs.findings_count = len(hypotheses)
                confidences = [h.get("confidence", {}).get("level", 0) for h in hypotheses.values()]
                confidence_map = {
                    "very_high": 0.95, "high": 0.7, "moderate": 0.5, "low": 0.3, "very_low": 0.1,
                }
                numeric_confidences = [confidence_map.get(c, 0.5) for c in confidences if isinstance(c, str)]
                if numeric_confidences:
                    rs.average_confidence = sum(numeric_confidences) / len(numeric_confidences)
            except Exception:
                pass

        if self._notification_manager:
            try:
                stats = self._notification_manager.get_stats()
                queue_info = stats.get("queue", {})
                rs.queue_size = queue_info.get("queue_size", queue_info.get("size", 0))
            except Exception:
                pass

        return rs

    def get_findings(self) -> list[dict[str, Any]]:
        if self._findings_cache:
            return self._findings_cache

        if self._state_manager:
            try:
                hs = self._state_manager.read("hypothesis_state.json")
                hypotheses = hs.get("_hg_hypotheses", {})
                result = []
                for hid, hdata in hypotheses.items():
                    entry = dict(hdata)
                    entry["finding_id"] = hid
                    result.append(entry)
                return result
            except Exception:
                pass

        return []

    def get_reports_list(self) -> list[dict[str, Any]]:
        if self._reports_cache:
            return self._reports_cache

        result: list[dict[str, Any]] = []
        report_dir = get_reports_dir()
        if report_dir.exists():
            for f in sorted(report_dir.glob("*"), reverse=True)[:20]:
                stat = f.stat() if f.exists() else None
                result.append({
                    "name": f.name,
                    "path": str(f.resolve()),
                    "format": f.suffix.lstrip("."),
                    "size": stat.st_size if stat else 0,
                    "created": datetime.fromtimestamp(stat.st_mtime).isoformat() if stat else "",
                })

        return result

    def get_queue_info(self) -> dict[str, Any]:
        info: dict[str, Any] = {"size": 0, "pending": 0, "processing": 0, "completed": 0, "failed": 0}

        if self._notification_manager:
            try:
                stats = self._notification_manager.get_stats()
                queue_info = stats.get("queue", {})
                info["size"] = queue_info.get("queue_size", queue_info.get("size", 0))
                info["pending"] = queue_info.get("queue_size", 0)
                info["completed"] = queue_info.get("processed", 0)
                info["failed"] = queue_info.get("failed", 0)
            except Exception:
                pass

        return info

    def get_settings(self) -> dict[str, Any]:
        settings: dict[str, Any] = {
            "mode": "normal",
            "enabled": True,
            "notify_critical": True,
            "notify_high": True,
            "notify_medium": True,
            "notify_low": False,
            "rate_limit_per_minute": 20,
            "retry_count": 3,
        }

        if self._config:
            try:
                settings["mode"] = self._config.notification_mode.value
                settings["enabled"] = self._config.enabled
                settings["notify_critical"] = self._config.notify_critical
                settings["notify_high"] = self._config.notify_high
                settings["notify_medium"] = self._config.notify_medium
                settings["notify_low"] = self._config.notify_low
                settings["rate_limit_per_minute"] = self._config.rate_limit_per_minute
                settings["retry_count"] = self._config.retry_count
            except Exception:
                pass

        return settings

    def pause_scan(self) -> dict[str, Any]:
        result: dict[str, Any] = {}

        if self._pipeline:
            try:
                self._pipeline.pause()
                cp = {}
                if self._state_manager:
                    try:
                        cp = self._state_manager.create_checkpoint(trigger="telegram_pause")
                    except Exception:
                        pass

                result["status"] = "paused"
                result["checkpoint_id"] = cp.get("checkpoint_id", "")
                result["cycle"] = self._pipeline.pstate.cycle_count if hasattr(self._pipeline, "pstate") else 0
            except Exception as e:
                return {"error": str(e)}
        else:
            result["paused"] = True

        if self._notification_manager:
            try:
                self._notification_manager.notify_checkpoint_created(
                    result.get("checkpoint_id", "manual"),
                    details="Paused via Telegram",
                )
            except Exception:
                pass

        return result

    def resume_scan(self) -> dict[str, Any]:
        result: dict[str, Any] = {}

        if self._pipeline:
            try:
                self._pipeline.resume()
                result["status"] = "resumed"
                result["cycle"] = self._pipeline.pstate.cycle_count if hasattr(self._pipeline, "pstate") else 0
            except Exception as e:
                return {"error": str(e)}
        else:
            result["resumed"] = True

        return result

    def stop_scan(self) -> dict[str, Any]:
        result: dict[str, Any] = {}

        if self._pipeline:
            try:
                cp = {}
                if self._state_manager:
                    try:
                        cp = self._state_manager.create_checkpoint(trigger="telegram_stop")
                    except Exception:
                        pass

                self._pipeline.stop()
                result["status"] = "stopped"
                result["checkpoint_id"] = cp.get("checkpoint_id", "")
                result["cycle"] = self._pipeline.pstate.cycle_count if hasattr(self._pipeline, "pstate") else 0
            except Exception as e:
                return {"error": str(e)}
        else:
            result["stopped"] = True

        if self._notification_manager:
            try:
                msg = NotificationMessage(
                    event=NotificationEvent.SCAN_FINISHED,
                    title="",
                    message="",
                    severity=Severity.INFO,
                    metadata={"status": "stopped_via_telegram"},
                )
                self._notification_manager.notify(msg)
            except Exception:
                pass

        return result

    def restart_runtime(self) -> dict[str, Any]:
        if self._pipeline:
            try:
                self._pipeline.stop()
                self._total_scans += 1
                return {"status": "restarted"}
            except Exception as e:
                return {"error": str(e)}
        return {"status": "restarted"}

    def send_test_notification(self) -> dict[str, Any]:
        if self._notification_manager:
            try:
                msg = NotificationMessage(
                    event=NotificationEvent.SCAN_STARTED,
                    title="",
                    message="",
                    severity=Severity.INFO,
                    metadata={"test": True, "timestamp": datetime.now(timezone.utc).isoformat()},
                )
                success = self._notification_manager.notify(msg)
                return {"sent": success}
            except Exception as e:
                return {"error": str(e)}
        return {"error": "Notification manager not configured"}

    def record_finding(self, finding: dict[str, Any]) -> None:
        self._findings_cache.append(finding)
        self._total_findings += 1

    def record_report(self, report_info: dict[str, Any]) -> None:
        self._reports_cache.append(report_info)
        self._total_reports += 1

    def record_hypothesis(self) -> None:
        self._total_hypotheses += 1

    def record_error(self) -> None:
        self._total_errors += 1

    def record_scan(self) -> None:
        self._total_scans += 1

    def update_history_cache(self, data: dict[str, Any]) -> None:
        self._history_cache.update(data)


class LogProvider:
    def __init__(self, log_dir: str | Path | None = None):
        self._log_dir = Path(log_dir if log_dir is not None else get_logs_dir())

    def get_logs(self, limit: int = 100, offset: int = 0) -> list[str]:
        if not self._log_dir.exists():
            log_file = get_logs_dir() / "framework.log"
            if log_file.exists():
                return self._read_log_file(log_file, limit, offset)
            return []

        log_files = sorted(self._log_dir.glob("*.log"), reverse=True)
        if not log_files:
            log_file = get_logs_dir() / "framework.log"
            if log_file.exists():
                return self._read_log_file(log_file, limit, offset)
            return []

        lines: list[str] = []
        for log_file in log_files[:3]:
            file_lines = self._read_log_file(log_file, limit, offset)
            lines = file_lines + lines
            if len(lines) >= limit + offset:
                break

        return lines[-limit - offset:]

    def _read_log_file(self, path: Path, limit: int, offset: int) -> list[str]:
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                all_lines = f.readlines()
            return [line.rstrip("\n\r") for line in all_lines[offset:][:limit] if line.strip()]
        except Exception as e:
            logger.debug("Failed to read log file %s: %s", path, e)
            return []
