import tempfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from framework.notifications.models import (
    NotificationEvent,
    NotificationMessage,
    Severity,
)
from framework.notifications.telegram_runtime import (
    CallbackHandler,
    CallbackResult,
    CommandHandler,
    CommandResult,
    LogProvider,
    RuntimeStatus,
    RuntimeStats,
    TelegramRuntime,
)


@pytest.fixture
def runtime():
    return TelegramRuntime()


@pytest.fixture
def runtime_with_pipeline():
    pipeline = MagicMock()
    pipeline.get_summary.return_value = {
        "status": "running",
        "cycle_count": 5,
        "graph_nodes": 100,
        "graph_edges": 200,
        "last_checkpoint": "cp_001",
    }
    pipeline.pstate.cycle_count = 5
    return TelegramRuntime(pipeline=pipeline)


class TestTelegramRuntime:
    def test_init(self, runtime):
        assert runtime._start_time > 0
        assert runtime._total_scans == 0
        assert runtime._total_findings == 0
        assert isinstance(runtime.callback_handler, CallbackHandler)
        assert isinstance(runtime.command_handler, CommandHandler)

    def test_set_pipeline(self, runtime):
        pipeline = MagicMock()
        runtime.set_pipeline(pipeline)
        assert runtime._pipeline is pipeline

    def test_set_notification_manager(self, runtime):
        mgr = MagicMock()
        runtime.set_notification_manager(mgr)
        assert runtime._notification_manager is mgr

    def test_get_status_default(self, runtime):
        status = runtime.get_status()
        assert status.status == "idle"
        assert status.cycle_count == 0

    def test_get_status_with_pipeline(self, runtime_with_pipeline):
        status = runtime_with_pipeline.get_status()
        assert status.status == "running"
        assert status.cycle_count == 5
        assert status.graph_nodes == 100
        assert status.graph_edges == 200

    def test_get_stats(self, runtime):
        stats = runtime.get_stats()
        assert isinstance(stats, RuntimeStats)
        assert stats.total_scans == 0
        assert stats.total_findings == 0
        assert stats.uptime_seconds >= 0

    def test_get_findings_empty(self, runtime):
        assert runtime.get_findings() == []

    def test_get_reports_list_empty(self, runtime):
        assert runtime.get_reports_list() == []

    def test_get_queue_info_default(self, runtime):
        info = runtime.get_queue_info()
        assert info["size"] == 0

    def test_pause_scan_no_pipeline(self, runtime):
        result = runtime.pause_scan()
        assert result.get("paused") is True

    def test_resume_scan_no_pipeline(self, runtime):
        result = runtime.resume_scan()
        assert result.get("resumed") is True

    def test_stop_scan_no_pipeline(self, runtime):
        result = runtime.stop_scan()
        assert result.get("stopped") is True

    def test_restart_runtime_no_pipeline(self, runtime):
        result = runtime.restart_runtime()
        assert result.get("status") == "restarted"

    def test_pause_scan_with_pipeline(self, runtime_with_pipeline):
        result = runtime_with_pipeline.pause_scan()
        assert result.get("status") == "paused"
        runtime_with_pipeline._pipeline.pause.assert_called_once()

    def test_resume_scan_with_pipeline(self, runtime_with_pipeline):
        result = runtime_with_pipeline.resume_scan()
        assert result.get("status") == "resumed"
        runtime_with_pipeline._pipeline.resume.assert_called_once()

    def test_stop_scan_with_pipeline(self, runtime_with_pipeline):
        result = runtime_with_pipeline.stop_scan()
        assert result.get("status") == "stopped"
        runtime_with_pipeline._pipeline.stop.assert_called_once()

    def test_send_test_notification(self, runtime):
        result = runtime.send_test_notification()
        assert result.get("error") == "Notification manager not configured"

    def test_send_test_notification_with_manager(self, runtime):
        mgr = MagicMock()
        mgr.notify.return_value = True
        runtime.set_notification_manager(mgr)
        result = runtime.send_test_notification()
        assert result.get("sent") is True

    def test_record_finding(self, runtime):
        runtime.record_finding({"finding_id": "f_001", "type": "XSS"})
        assert runtime._total_findings == 1
        assert len(runtime._findings_cache) == 1

    def test_record_report(self, runtime):
        runtime.record_report({"name": "report.md", "path": "/tmp/report.md"})
        assert runtime._total_reports == 1
        assert len(runtime._reports_cache) == 1

    def test_record_hypothesis(self, runtime):
        runtime.record_hypothesis()
        assert runtime._total_hypotheses == 1

    def test_record_error(self, runtime):
        runtime.record_error()
        assert runtime._total_errors == 1

    def test_record_scan(self, runtime):
        runtime.record_scan()
        assert runtime._total_scans == 1

    def test_get_settings_default(self, runtime):
        settings = runtime.get_settings()
        assert settings["mode"] == "normal"
        assert settings["enabled"] is True

    def test_get_settings_with_config(self, runtime):
        config = MagicMock()
        config.notification_mode.value = "verbose"
        config.enabled = True
        config.notify_critical = True
        config.notify_high = True
        config.notify_medium = True
        config.notify_low = True
        config.rate_limit_per_minute = 30
        config.retry_count = 5
        runtime._config = config

        with patch.object(config, "notification_mode", create=True) as nm:
            nm.value = "verbose"
            settings = runtime.get_settings()
            assert settings["mode"] == "verbose"
            assert settings["rate_limit_per_minute"] == 30
            assert settings["retry_count"] == 5

    def test_get_history_empty(self, runtime):
        history = runtime.get_history()
        assert history["findings"] == []
        assert history["reports"] == []
        assert history["knowledge_base"]["entries"] == 0

    def test_get_history_with_state_manager(self, runtime):
        sm = MagicMock()
        sm.read.return_value = {
            "_hg_hypotheses": {
                "hyp_001": {"vulnerability_type": "XSS", "confidence": 0.9},
            },
        }
        runtime._state_manager = sm
        history = runtime.get_history()
        assert len(history["findings"]) == 1

    def test_get_finding_details_from_state(self, runtime):
        sm = MagicMock()
        sm.read.return_value = {
            "_hg_hypotheses": {
                "hyp_001": {
                    "vulnerability_type": "XSS",
                    "confidence": 0.9,
                    "target": "example.com",
                },
            },
        }
        runtime._state_manager = sm
        details = runtime.get_finding_details("hyp_001")
        assert details is not None
        assert details["vulnerability_type"] == "XSS"
        assert details["finding_id"] == "hyp_001"

    def test_get_finding_details_from_cache(self, runtime):
        runtime.record_finding({"finding_id": "f_001", "vulnerability_type": "SQLi"})
        details = runtime.get_finding_details("f_001")
        assert details is not None
        assert details["vulnerability_type"] == "SQLi"

    def test_get_finding_details_not_found(self, runtime):
        assert runtime.get_finding_details("nonexistent") is None

    def test_revalidate_finding_no_reviewer(self, runtime):
        runtime.record_finding({"finding_id": "f_001", "confidence": 0.8, "evidence": ["test"]})
        result = runtime.revalidate_finding("f_001")
        assert result["finding_id"] == "f_001"
        assert result["status"] in ("approved", "needs_review")

    def test_revalidate_finding_with_reviewer(self, runtime):
        reviewer = MagicMock()
        reviewer.review_by_id.return_value = {
            "finding_id": "f_001",
            "confidence": 0.95,
            "status": "approved",
            "evidence": ["confirmed"],
        }
        runtime._reviewer = reviewer
        result = runtime.revalidate_finding("f_001")
        assert result["status"] == "approved"
        assert result["confidence"] == 0.95

    def test_get_report_path_latest_none(self, runtime):
        assert runtime.get_report_path("latest") is None

    def test_get_report_path_absolute(self, runtime):
        with tempfile.NamedTemporaryFile(suffix=".md", delete=False) as f:
            f.write(b"test")
            path = f.name
        try:
            result = runtime.get_report_path(path)
            assert result is not None
            assert result.endswith(".md")
        finally:
            Path(path).unlink(missing_ok=True)

    def test_get_report_path_from_cache(self, runtime):
        runtime.record_report({"name": "report.md", "path": "/nonexistent/report.md"})
        assert runtime.get_report_path("report.md") is None

    def test_generate_report(self, runtime):
        reporter = MagicMock()
        reporter.generate.return_value = "/tmp/test_report.md"
        runtime._reporter = reporter
        result = runtime.generate_report("latest")
        assert result is not None
        assert "test_report" in result

    def test_generate_report_no_reporter(self, runtime):
        assert runtime.generate_report("latest") is None

    def test_get_graph_json_no_graph(self, runtime):
        assert runtime.get_graph_json() is None

    def test_get_graph_json_from_pipeline(self, runtime_with_pipeline):
        result = runtime_with_pipeline.get_graph_json()
        assert result is not None
        assert result["nodes"] == 100
        assert result["edges"] == 200

    def test_get_graph_json_from_attack_graph(self, runtime):
        ag = MagicMock()
        ag.summary.return_value = {"nodes": 50, "edges": 75, "by_type": {"domain": 50}}
        runtime._attack_graph = ag
        result = runtime.get_graph_json()
        assert result["nodes"] == 50
        assert result["edges"] == 75

    def test_get_graph_export_no_dir(self, runtime):
        assert runtime.get_graph_export("latest") is None


class TestCallbackHandler:
    def test_init(self, runtime):
        handler = CallbackHandler(runtime)
        assert handler._runtime is runtime

    def test_unknown_callback(self, runtime):
        handler = CallbackHandler(runtime)
        result = handler.process("unknown_action")
        assert result.toast == "Unknown action"

    def test_details_not_found(self, runtime):
        handler = CallbackHandler(runtime)
        result = handler.process("details:nonexistent")
        assert result.toast == "Finding not found"

    def test_details_found(self, runtime):
        runtime.record_finding({
            "finding_id": "f_001",
            "vulnerability_type": "XSS",
            "confidence": 0.9,
            "target": "example.com",
            "endpoint": "/page",
            "method": "GET",
            "status_code": 200,
            "severity": "high",
        })
        handler = CallbackHandler(runtime)
        result = handler.process("details:f_001")
        assert result.toast == "Details retrieved"
        assert result.message is not None

    def test_details_found_from_state(self, runtime):
        sm = MagicMock()
        sm.read.return_value = {
            "_hg_hypotheses": {
                "hyp_001": {
                    "vulnerability_type": "SQLi",
                    "confidence": 0.85,
                    "target": "example.com",
                },
            },
        }
        runtime._state_manager = sm
        handler = CallbackHandler(runtime)
        result = handler.process("details:hyp_001")
        assert result.toast == "Details retrieved"
        assert result.message is not None

    def test_revalidate(self, runtime):
        runtime.record_finding({"finding_id": "f_001", "confidence": 0.8})
        handler = CallbackHandler(runtime)
        result = handler.process("revalidate:f_001")
        assert "Revalidation" in result.toast
        assert result.message is not None

    def test_report_latest_none(self, runtime):
        handler = CallbackHandler(runtime)
        result = handler.process("report:latest")
        assert "not found" in result.toast

    def test_report_with_file(self, runtime):
        with tempfile.NamedTemporaryFile(suffix=".md", delete=False) as f:
            f.write(b"# Report")
            path = f.name
        try:
            result = runtime.get_report_path(path)
            runtime._reporter = MagicMock()
            handler = CallbackHandler(runtime)
            result = handler.process(f"report:{path}")
            assert result.toast == "Report ready"
        finally:
            Path(path).unlink(missing_ok=True)

    def test_logs(self, runtime):
        with tempfile.NamedTemporaryFile(suffix=".log", mode="w", delete=False) as f:
            f.write("line1\nline2\nline3\n")
            path = f.name
        try:
            runtime._log_provider = LogProvider(log_dir="/nonexistent")
            handler = CallbackHandler(runtime)
            result = handler.process("logs")
            assert result.toast in ("No logs available", "3 log lines")
            assert result.message is not None or "No logs" in result.toast
        finally:
            Path(path).unlink(missing_ok=True)

    def test_graph_no_data(self, runtime):
        handler = CallbackHandler(runtime)
        result = handler.process("graph:latest")
        assert result.toast == "No attack graph data available"

    def test_graph_with_json(self, runtime_with_pipeline):
        handler = CallbackHandler(runtime_with_pipeline)
        result = handler.process("graph:latest")
        assert result.toast == "Graph summary"
        assert result.message is not None

    def test_history(self, runtime):
        handler = CallbackHandler(runtime)
        result = handler.process("history")
        assert result.toast == "History retrieved"
        assert result.message is not None

    def test_stats(self, runtime):
        handler = CallbackHandler(runtime)
        result = handler.process("stats")
        assert result.toast == "Statistics retrieved"
        assert result.message is not None

    def test_pause(self, runtime_with_pipeline):
        handler = CallbackHandler(runtime_with_pipeline)
        result = handler.process("pause")
        assert result.toast == "Scan paused"
        assert result.message is not None

    def test_resume(self, runtime_with_pipeline):
        handler = CallbackHandler(runtime_with_pipeline)
        result = handler.process("resume")
        assert result.toast == "Scan resumed"
        assert result.message is not None

    def test_stop(self, runtime_with_pipeline):
        handler = CallbackHandler(runtime_with_pipeline)
        result = handler.process("stop")
        assert result.toast == "Scan stopped"
        assert result.message is not None


class TestCommandHandler:
    def test_init(self, runtime):
        handler = CommandHandler(runtime)
        assert handler._runtime is runtime

    def test_unknown_command(self, runtime):
        handler = CommandHandler(runtime)
        result = handler.process("unknown_cmd")
        assert "Unknown command" in result.text

    def test_start(self, runtime):
        handler = CommandHandler(runtime)
        result = handler.process("/start")
        assert "Bug Bounty Bot" in result.text

    def test_help(self, runtime):
        handler = CommandHandler(runtime)
        result = handler.process("/help")
        assert "Available Commands" in result.text

    def test_help_with_arg(self, runtime):
        handler = CommandHandler(runtime)
        result = handler.process("/help", "start")
        assert "Start" in result.text

    def test_help_with_invalid_arg(self, runtime):
        handler = CommandHandler(runtime)
        result = handler.process("/help", "nonexistent")
        assert "No help available" in result.text

    def test_status(self, runtime):
        handler = CommandHandler(runtime)
        result = handler.process("/status")
        assert "Status" in result.text

    def test_status_with_pipeline(self, runtime_with_pipeline):
        handler = CommandHandler(runtime_with_pipeline)
        result = handler.process("/status")
        assert "running" in result.text
        assert "5" in result.text

    def test_stats(self, runtime):
        handler = CommandHandler(runtime)
        result = handler.process("/stats")
        assert "Statistics" in result.text

    def test_history(self, runtime):
        handler = CommandHandler(runtime)
        result = handler.process("/history")
        assert "History" in result.text

    def test_findings_empty(self, runtime):
        handler = CommandHandler(runtime)
        result = handler.process("/findings")
        assert "No findings yet" in result.text

    def test_findings_with_data(self, runtime):
        runtime.record_finding({"finding_id": "f_001", "vulnerability_type": "XSS", "confidence": 0.9, "severity": "high", "target": "example.com"})
        handler = CommandHandler(runtime)
        result = handler.process("/findings")
        assert "XSS" in result.text
        assert "90%" in result.text

    def test_reports_empty(self, runtime):
        handler = CommandHandler(runtime)
        result = handler.process("/reports")
        assert "No reports available" in result.text

    def test_logs(self, runtime):
        handler = CommandHandler(runtime)
        result = handler.process("/logs")
        assert "No logs available" in result.text or "```" in result.text

    def test_graph_no_data(self, runtime):
        handler = CommandHandler(runtime)
        result = handler.process("/graph")
        assert "No attack graph data" in result.text

    def test_graph_with_data(self, runtime_with_pipeline):
        handler = CommandHandler(runtime_with_pipeline)
        result = handler.process("/graph")
        assert "Attack Graph" in result.text
        assert "100" in result.text

    def test_queue(self, runtime):
        handler = CommandHandler(runtime)
        result = handler.process("/queue")
        assert "Task Queue" in result.text

    def test_pause(self, runtime_with_pipeline):
        handler = CommandHandler(runtime_with_pipeline)
        result = handler.process("/pause")
        assert "Scan Paused" in result.text

    def test_resume(self, runtime_with_pipeline):
        handler = CommandHandler(runtime_with_pipeline)
        result = handler.process("/resume")
        assert "Scan Resumed" in result.text

    def test_stop(self, runtime_with_pipeline):
        handler = CommandHandler(runtime_with_pipeline)
        result = handler.process("/stop")
        assert "Scan Stopped" in result.text

    def test_restart(self, runtime):
        handler = CommandHandler(runtime)
        result = handler.process("/restart")
        assert "Runtime restarted" in result.text

    def test_settings(self, runtime):
        handler = CommandHandler(runtime)
        result = handler.process("/settings")
        assert "Notification Settings" in result.text

    def test_test(self, runtime):
        handler = CommandHandler(runtime)
        result = handler.process("/test")
        assert "Test notification" in result.text or "failed" in result.text


class TestLogProvider:
    def test_init(self):
        provider = LogProvider()
        assert provider._log_dir.name == "logs"

    def test_get_logs_no_dir(self):
        provider = LogProvider(log_dir="/nonexistent_log_dir_xyz")
        logs = provider.get_logs(limit=10)
        assert logs == []

    def test_get_logs_from_framework_log(self):
        with tempfile.NamedTemporaryFile(suffix=".log", mode="w", delete=False) as f:
            f.write("line1\nline2\nline3\n")
            name = f.name

        provider = LogProvider(log_dir="/nonexistent")
        try:
            _ = provider.get_logs(limit=10)
        finally:
            Path(name).unlink(missing_ok=True)

    def test_read_log_file(self):
        with tempfile.NamedTemporaryFile(suffix=".log", mode="w", delete=False) as f:
            f.write("line1\nline2\nline3\n")
            path = Path(f.name)

        provider = LogProvider(log_dir="/nonexistent")
        try:
            lines = provider._read_log_file(path, limit=10, offset=0)
            assert len(lines) == 3
            assert lines[0] == "line1"

            lines_offset = provider._read_log_file(path, limit=10, offset=1)
            assert len(lines_offset) == 2
            assert lines_offset[0] == "line2"

            lines_limit = provider._read_log_file(path, limit=2, offset=0)
            assert len(lines_limit) == 2
        finally:
            path.unlink(missing_ok=True)

    def test_read_log_file_not_found(self):
        provider = LogProvider(log_dir="/nonexistent")
        lines = provider._read_log_file(Path("/nonexistent_file_xyz.log"), limit=10, offset=0)
        assert lines == []


class TestCallbackResult:
    def test_default(self):
        result = CallbackResult()
        assert result.toast == "..."
        assert result.message is None
        assert result.file_path is None

    def test_with_message(self):
        msg = NotificationMessage(
            event=NotificationEvent.BUG_FOUND,
            title="Test",
            message="msg",
            severity=Severity.HIGH,
        )
        result = CallbackResult(toast="Done", message=msg)
        assert result.toast == "Done"
        assert result.message is msg

    def test_with_file(self):
        result = CallbackResult(toast="File ready", file_path="/tmp/report.md", file_caption="Report")
        assert result.file_path == "/tmp/report.md"
        assert result.file_caption == "Report"


class TestCommandResult:
    def test_default(self):
        result = CommandResult(text="Hello")
        assert result.text == "Hello"
        assert result.parse_mode == "MarkdownV2"

    def test_with_message(self):
        msg = NotificationMessage(
            event=NotificationEvent.SCAN_STARTED,
            title="Scan",
            message="started",
            severity=Severity.INFO,
        )
        result = CommandResult(text="Done", message=msg)
        assert result.message is msg


class TestRuntimeStatus:
    def test_default(self):
        rs = RuntimeStatus()
        assert rs.status == "idle"
        assert rs.cycle_count == 0

    def test_with_values(self):
        rs = RuntimeStatus(
            status="running",
            cycle_count=10,
            graph_nodes=500,
            graph_edges=1000,
            findings_count=25,
            critical_findings=3,
            average_confidence=0.85,
        )
        assert rs.status == "running"
        assert rs.cycle_count == 10
        assert rs.findings_count == 25


class TestRuntimeStats:
    def test_default(self):
        rs = RuntimeStats()
        assert rs.total_scans == 0
        assert rs.runtime_status.status == "idle"

    def test_with_values(self):
        status = RuntimeStatus(status="running", cycle_count=5)
        rs = RuntimeStats(
            runtime_status=status,
            total_scans=2,
            total_findings=15,
            uptime_seconds=3600,
        )
        assert rs.total_scans == 2
        assert rs.runtime_status.status == "running"
        assert rs.uptime_seconds == 3600
