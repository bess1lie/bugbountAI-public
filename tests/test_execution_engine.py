from __future__ import annotations

from typing import Any
from framework.execution_engine import ExecutionEngine, ExecutionTask


class StubAdapter:
    capability_id = "stub"
    tool_name = "stub"

    def run(self, target: str, timeout: int = 120, **kwargs) -> Any:
        from framework.core.adapter_base import AdapterResult
        return AdapterResult(success=True, data=[{"target": target}])


def test_engine_register_resolve():
    engine = ExecutionEngine()
    adapter = StubAdapter()
    engine.register(adapter)
    assert engine.resolve("stub") is adapter


def test_engine_capabilities():
    engine = ExecutionEngine()
    engine.register(StubAdapter())
    assert "stub" in engine.capabilities()


def test_engine_missing_capability():
    engine = ExecutionEngine()
    import pytest
    with pytest.raises(ValueError, match="No adapter registered"):
        engine.execute(ExecutionTask(capability_id="missing", target="x"))


def test_engine_execute(tmp_path):
    engine = ExecutionEngine(journal_dir=str(tmp_path / "journal"))
    engine.register(StubAdapter())
    task = ExecutionTask(capability_id="stub", target="example.com", timeout=10)
    record = engine.execute(task)
    assert record.result.success is True
    assert record.result.data[0]["target"] == "example.com"
    assert record.adapter_name == "stub"
    assert record.run_id is not None

    journal = engine.get_journal()
    assert len(journal) >= 1


def test_engine_journal_persists(tmp_path):
    jdir = tmp_path / "journal"
    engine = ExecutionEngine(journal_dir=str(jdir))
    engine.register(StubAdapter())
    engine.execute(ExecutionTask(capability_id="stub", target="a.com"))
    engine.execute(ExecutionTask(capability_id="stub", target="b.com"))
    entries = engine.get_journal()
    targets = [e["target"] for e in entries]
    assert "a.com" in targets
    assert "b.com" in targets
