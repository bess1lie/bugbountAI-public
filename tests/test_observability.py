from __future__ import annotations

import logging

from framework.observability import (
    CorrelationID,
    get_correlation_id,
    set_correlation_id,
    StructuredLogger,
    get_logger,
)


class TestCorrelationID:
    def test_generate_new(self):
        cid = CorrelationID.new()
        assert len(cid) == 8

    def test_set_and_get(self):
        CorrelationID.set("test-id")
        assert CorrelationID.get() == "test-id"

    def test_generate_and_set(self):
        cid = CorrelationID.generate_and_set()
        assert CorrelationID.get() == cid
        assert len(cid) == 8

    def test_default_empty(self):
        CorrelationID.set("")
        assert CorrelationID.get() == ""

    def test_function_interface(self):
        set_correlation_id("func-id")
        assert get_correlation_id() == "func-id"


class TestStructuredLogger:
    def test_info_logs_json(self, caplog):
        caplog.set_level(logging.INFO)
        sl = StructuredLogger("test_logger")
        sl.info("test message", component="test")
        assert len(caplog.records) >= 1
        last = caplog.records[-1]
        assert last.levelname == "INFO"
        assert "test message" in last.getMessage()

    def test_warning_logs(self, caplog):
        caplog.set_level(logging.WARNING)
        sl = StructuredLogger("test_warn")
        sl.warning("warning message")
        assert any("warning message" in r.getMessage() for r in caplog.records)

    def test_error_logs(self, caplog):
        caplog.set_level(logging.ERROR)
        sl = StructuredLogger("test_err")
        sl.error("error message")
        assert any("error message" in r.getMessage() for r in caplog.records)

    def test_debug_logs(self, caplog):
        caplog.set_level(logging.DEBUG)
        sl = StructuredLogger("test_debug")
        sl.debug("debug message")
        assert any("debug message" in r.getMessage() for r in caplog.records)

    def test_critical_logs(self, caplog):
        caplog.set_level(logging.CRITICAL)
        sl = StructuredLogger("test_crit")
        sl.critical("critical message")
        assert any("critical message" in r.getMessage() for r in caplog.records)

    def test_adds_correlation_id(self, caplog):
        caplog.set_level(logging.INFO)
        CorrelationID.set("corr-123")
        sl = StructuredLogger("corr_test")
        sl.info("with corr")
        found = False
        for r in caplog.records:
            if "corr-123" in r.getMessage():
                found = True
                break
        assert found

    def test_get_logger_singleton(self):
        l1 = get_logger("singleton_test")
        l2 = get_logger("singleton_test")
        assert l1 is l2

    def test_different_loggers(self):
        l1 = get_logger("unique_a")
        l2 = get_logger("unique_b")
        assert l1 is not l2

    def test_extra_data_in_log(self, caplog):
        caplog.set_level(logging.INFO)
        sl = StructuredLogger("data_test")
        sl.info("with data", key="value", number=42)
        found = False
        for r in caplog.records:
            msg = r.getMessage()
            if "value" in msg and "42" in msg:
                found = True
                break
        assert found
