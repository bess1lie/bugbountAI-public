from __future__ import annotations

from framework.core.runner import check_tool, ToolNotFoundError


def test_check_tool_found():
    path = check_tool("python3")
    assert path is not None
    assert "python3" in path


def test_check_tool_not_found():
    try:
        check_tool("nonexistent_tool_xyzzy")
        assert False, "Should have raised ToolNotFoundError"
    except ToolNotFoundError as e:
        assert "nonexistent_tool_xyzzy" in str(e)
