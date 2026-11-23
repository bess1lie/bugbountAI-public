import pytest
from unittest.mock import MagicMock
from orchestrator.queue import Task
from executor.executor import Executor
from framework.execution_engine import ExecutionEngine, ExecutionRecord, ExecutionTask
from framework.core.adapter_base import AdapterResult


@pytest.fixture
def mock_engine():
    return MagicMock(spec=ExecutionEngine)


@pytest.fixture
def executor(mock_engine):
    return Executor(execution_engine=mock_engine)


def make_record(success: bool = True, error: str | None = None) -> ExecutionRecord:
    return ExecutionRecord(
        task=ExecutionTask(capability_id="test", target="example.com"),
        result=AdapterResult(success=success, error=error),
        adapter_name="test_adapter",
        run_id="run_001",
        timestamp="2025-01-01T00:00:00",
    )


def test_execute_task_success(executor, mock_engine):
    task = Task(
        program_name="test_task",
        priority=1,
        metadata={"capability_id": "sqli", "target": "https://example.com"},
    )
    mock_engine.execute.return_value = make_record(success=True)

    result = executor.execute_task(task)

    assert result is True
    mock_engine.execute.assert_called_once()
    et: ExecutionTask = mock_engine.execute.call_args[0][0]
    assert et.capability_id == "sqli"
    assert et.target == "https://example.com"


def test_execute_task_failure(executor, mock_engine):
    task = Task(
        program_name="test_task",
        priority=1,
        metadata={"capability_id": "sqli", "target": "https://example.com"},
    )
    mock_engine.execute.return_value = make_record(success=False, error="error")

    result = executor.execute_task(task)

    assert result is False
    mock_engine.execute.assert_called_once()


def test_execute_task_missing_capability_id(executor, mock_engine):
    task = Task(program_name="test_task", priority=1, metadata={})

    result = executor.execute_task(task)

    assert result is False
    mock_engine.execute.assert_not_called()


def test_execute_task_unregistered_capability(executor, mock_engine):
    task = Task(
        program_name="test_task",
        priority=1,
        metadata={"capability_id": "nonexistent", "target": "example.com"},
    )
    mock_engine.execute.side_effect = ValueError(
        "No adapter registered for capability 'nonexistent'"
    )

    result = executor.execute_task(task)

    assert result is False
    mock_engine.execute.assert_called_once()


def test_execute_task_with_params_and_timeout(executor, mock_engine):
    task = Task(
        program_name="test_task",
        priority=1,
        metadata={
            "capability_id": "subdomain_enumeration",
            "target": "example.com",
            "params": {"recursive": True},
            "timeout": 300,
        },
    )
    mock_engine.execute.return_value = make_record(success=True)

    result = executor.execute_task(task)

    assert result is True
    et: ExecutionTask = mock_engine.execute.call_args[0][0]
    assert et.params == {"recursive": True}
    assert et.timeout == 300
