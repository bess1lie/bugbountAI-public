from __future__ import annotations

import logging
import shutil
import subprocess
from typing import List

logger = logging.getLogger(__name__)

# Публичная сборка: активные сетевыеsubprocess-сканеры полностью отключены.
# RequestGuard контролирует только HTTP-клиенты Python и не видит сокеты
# дочерних процессов, поэтому запуск этих бинарников запрещён на уровне
# единственного choke point, независимо от порядка импортов.
_BLOCKED_ACTIVE_TOOLS = frozenset({
    'subfinder', 'dnsx', 'httpx', 'katana', 'ffuf',
})
_SHELLS = frozenset({'sh', 'bash', 'dash', 'zsh', 'cmd', 'cmd.exe', 'powershell', 'pwsh'})


class BlockedActiveToolError(PermissionError):
    """Активный сетевой сканер запрещён в публичной сборке."""


def _assert_active_tools_blocked(cmd: List[str]) -> None:
    if not cmd:
        return
    import os
    import re
    tokens: List[str] = []
    for part in cmd:
        part = str(part)
        tokens.append(os.path.basename(part))
        tokens.extend(re.findall(r'[A-Za-z0-9_.-]+', part))
    shell_mode = tokens[0].lower() in _SHELLS
    for token in tokens:
        name = os.path.basename(token).lower()
        if name in _BLOCKED_ACTIVE_TOOLS or (shell_mode and name in _BLOCKED_ACTIVE_TOOLS):
            raise BlockedActiveToolError(
                f"Active network scanner '{name}' is disabled in the public build: "
                "no egress control for child processes."
            )


class ToolNotFoundError(Exception):
    def __init__(self, tool: str):
        self.tool = tool
        super().__init__(f"Required tool not found: '{tool}'. Please install it and ensure it's in your PATH.")


class ToolTimeoutError(Exception):
    pass


def check_tool(tool: str) -> str:
    path = shutil.which(tool)
    if path is None:
        raise ToolNotFoundError(tool)
    return path


def run_tool(
    cmd: List[str],
    timeout: int = 300,
    check_binary: bool = True,
) -> subprocess.CompletedProcess:
    _assert_active_tools_blocked(cmd)
    if check_binary and cmd:
        check_tool(cmd[0])

    logger.info("Running: %s", " ".join(cmd))

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        raise ToolTimeoutError(f"Tool '{cmd[0]}' timed out after {timeout}s")
    except FileNotFoundError:
        raise ToolNotFoundError(cmd[0])

    if result.returncode != 0:
        logger.warning(
            "Tool '%s' exited with code %d: %s",
            cmd[0],
            result.returncode,
            result.stderr.strip(),
        )

    return result
