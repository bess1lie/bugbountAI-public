from __future__ import annotations

import json
import logging
import uuid
from contextvars import ContextVar
from datetime import datetime, timezone
from typing import Any

from framework.paths import get_logs_dir

_correlation_id: ContextVar[str] = ContextVar("correlation_id", default="")
_pipeline_id: ContextVar[str] = ContextVar("pipeline_id", default="")
_plan_id: ContextVar[str] = ContextVar("plan_id", default="")
_task_id: ContextVar[str] = ContextVar("task_id", default="")


class CorrelationID:
    @staticmethod
    def new() -> str:
        return str(uuid.uuid4())[:8]

    @staticmethod
    def get() -> str:
        return _correlation_id.get()

    @staticmethod
    def set(value: str) -> None:
        _correlation_id.set(value)

    @staticmethod
    def generate_and_set() -> str:
        cid = CorrelationID.new()
        CorrelationID.set(cid)
        return cid


def get_correlation_id() -> str:
    return _correlation_id.get()


def set_correlation_id(value: str) -> None:
    _correlation_id.set(value)


def get_pipeline_id() -> str:
    return _pipeline_id.get()


def set_pipeline_id(value: str) -> None:
    _pipeline_id.set(value)


def get_plan_id() -> str:
    return _plan_id.get()


def set_plan_id(value: str) -> None:
    _plan_id.set(value)


def get_task_id() -> str:
    return _task_id.get()


def set_task_id(value: str) -> None:
    _task_id.set(value)


class StructuredLogger:
    def __init__(self, name: str, log_dir: str | None = None):
        self._logger = logging.getLogger(name)
        self.log_dir = str(log_dir if log_dir is not None else get_logs_dir())

    def _log(self, level: int, msg: str, **kwargs: Any) -> None:
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": logging.getLevelName(level),
            "logger": self._logger.name,
            "correlation_id": _correlation_id.get() or None,
            "pipeline_id": _pipeline_id.get() or None,
            "plan_id": _plan_id.get() or None,
            "task_id": _task_id.get() or None,
            "message": msg,
            "data": kwargs if kwargs else None,
        }
        line = json.dumps(record, default=str, ensure_ascii=False)
        self._logger.log(level, "%s", line)

    def debug(self, msg: str, **kwargs: Any) -> None:
        self._log(logging.DEBUG, msg, **kwargs)

    def info(self, msg: str, **kwargs: Any) -> None:
        self._log(logging.INFO, msg, **kwargs)

    def warning(self, msg: str, **kwargs: Any) -> None:
        self._log(logging.WARNING, msg, **kwargs)

    def error(self, msg: str, **kwargs: Any) -> None:
        self._log(logging.ERROR, msg, **kwargs)

    def critical(self, msg: str, **kwargs: Any) -> None:
        self._log(logging.CRITICAL, msg, **kwargs)


_loggers: dict[str, StructuredLogger] = {}


def get_logger(name: str, log_dir: str | None = None) -> StructuredLogger:
    if name not in _loggers:
        _loggers[name] = StructuredLogger(name, log_dir)
    return _loggers[name]
