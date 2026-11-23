from __future__ import annotations

import time
from pathlib import Path

from framework.metrics.collector import MetricsCollector as MetricCollector
from framework.metrics.timeit import timeit, TimeContext


class TestMetricCollector:
    def test_singleton(self):
        MetricCollector.reset_instance()
        m1 = MetricCollector.get_instance()
        m2 = MetricCollector.get_instance()
        assert m1 is m2

    def test_record(self, tmp_path: Path):
        mc = MetricCollector(metrics_dir=str(tmp_path / "metrics"))
        mc.record_value("test_metric", 42, unit="count")
        summary = mc.summary()
        assert summary["total_entries"] == 1
        assert summary["counts"].get("test_metric") == 42

    def test_timing_context(self, tmp_path: Path):
        mc = MetricCollector(metrics_dir=str(tmp_path / "metrics"))
        with TimeContext(name="test_timing", collector=mc):
            time.sleep(0.01)
        summary = mc.summary()
        assert "test_timing" in summary["timings"]
        assert summary["timings"]["test_timing"]["count"] == 1
        assert summary["timings"]["test_timing"]["avg"] > 0

    def test_timeit_decorator(self, tmp_path: Path):
        mc = MetricCollector(metrics_dir=str(tmp_path / "metrics"))

        @timeit("decorated_func", collector=mc)
        def my_func():
            time.sleep(0.01)
            return 42

        result = my_func()
        assert result == 42
        summary = mc.summary()
        assert "decorated_func" in summary["timings"]

    def test_summary_multiple_timings(self, tmp_path: Path):
        mc = MetricCollector(metrics_dir=str(tmp_path / "metrics"))
        for _ in range(3):
            with TimeContext(name="multi", collector=mc):
                time.sleep(0.005)
        summary = mc.summary()
        assert summary["timings"]["multi"]["count"] == 3
        assert summary["timings"]["multi"]["avg"] > 0

    def test_save_load(self, tmp_path: Path):
        mc = MetricCollector(metrics_dir=str(tmp_path / "metrics"))
        mc.record_value("test", 1)
        mc.save("test_metrics.json")
        saved = (tmp_path / "metrics" / "test_metrics.json")
        assert saved.exists()
        import json
        data = json.loads(saved.read_text())
        assert data["summary"]["total_entries"] == 1

    def test_clear(self, tmp_path: Path):
        mc = MetricCollector(metrics_dir=str(tmp_path / "metrics"))
        mc.record_value("test", 1)
        mc.clear()
        assert mc.summary()["total_entries"] == 0

    def test_tags(self, tmp_path: Path):
        mc = MetricCollector(metrics_dir=str(tmp_path / "metrics"))
        mc.record_value("tagged_metric", 10, unit="count", component="planner")
        summary = mc.summary()
        assert summary["total_entries"] == 1

    def test_reset_instance(self):
        MetricCollector.reset_instance()
        assert MetricCollector._instance is None

    def test_timing_with_tags(self, tmp_path: Path):
        mc = MetricCollector(metrics_dir=str(tmp_path / "metrics"))
        with TimeContext(name="timing_with_tags", tags={"component": "test"}, collector=mc):
            time.sleep(0.005)
        summary = mc.summary()
        assert "timing_with_tags" in summary["timings"]
