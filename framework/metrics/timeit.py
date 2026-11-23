from __future__ import annotations

import time
from functools import wraps
from typing import Any, Callable

from framework.metrics.collector import MetricsCollector


class TimeContext:
    def __init__(
        self,
        name: str,
        tags: dict[str, Any] | None = None,
        *,
        collector: MetricsCollector | None = None,
    ):
        self._name = name
        self._tags = tags or {}
        self._start: float | None = None
        self._collector = collector or MetricsCollector.get_instance()

    def __enter__(self) -> TimeContext:
        self._start = time.monotonic()
        return self

    def __exit__(self, *args: Any) -> None:
        if self._start is not None:
            elapsed = (time.monotonic() - self._start) * 1000
            self._collector.record_timing(self._name, elapsed)


def timeit(
    name: str,
    *,
    collector: MetricsCollector | None = None,
) -> Callable[..., Any]:
    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            start = time.monotonic()
            try:
                return func(*args, **kwargs)
            finally:
                elapsed = (time.monotonic() - start) * 1000
                c = collector or MetricsCollector.get_instance()
                c.record_timing(name, elapsed)
        return wrapper
    return decorator
