from __future__ import annotations

from framework.core.adapter_base import Adapter, AdapterResult


class EchoAdapter(Adapter):
    capability_id = "echo"
    tool_name = "echo"
    description = "Echo test adapter"

    def build_cmd(self, target: str, **kwargs) -> list[str]:
        return ["echo", target]

    def parse_output(self, stdout: str) -> list[dict]:
        return [{"line": line} for line in stdout.splitlines() if line.strip()]


def test_adapter_echo(tmp_path):
    adapter = EchoAdapter(artifacts_dir=str(tmp_path / "artifacts"))
    result = adapter.run("hello", timeout=10)
    assert result.success is True
    assert len(result.data) == 1
    assert result.data[0]["line"] == "hello"
    assert result.artifact_path is not None


def test_adapter_invalid_target():
    adapter = EchoAdapter()
    result = adapter.run("", timeout=10)
    assert result.success is False
    assert "Invalid target" in (result.error or "")


def test_adapter_result_to_dict():
    result = AdapterResult(success=True, data=[{"key": "val"}], duration_seconds=1.5)
    d = result.to_dict()
    assert d["success"] is True
    assert d["duration_seconds"] == 1.5


def test_adapter_parse_json_lines():
    adapter = EchoAdapter()
    stdout = '{"a": 1}\n{"b": 2}\n'
    result = adapter.parse_output(stdout)
    # EchoAdapter's parse_output splits by lines, not JSON
    assert len(result) == 2
