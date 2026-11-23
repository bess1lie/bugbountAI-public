"""Public-profile policy: active subprocess recon tools are permanently disabled.

``subfinder``, ``dnsx``, ``httpx``, ``katana`` and ``ffuf`` spawn their own
processes and open their own sockets.  There is **no network egress control for
child processes** in the public profile: RequestGuard (and the in-process HTTP
guards built on it) can only observe traffic made by this Python process.  A
spawned binary's connections never pass through RequestGuard, so scope/egress
enforcement cannot be claimed for those tools.

For that reason the public profile never starts them.  There is no opt-in:
environment variables, attestation files, scope files, ``force``/``confirmed``
flags and human "yes" answers are all ignored.  Fail-closed enforcement is
applied in two places:

1. every adapter's ``run()`` returns a disabled result immediately, before any
   command is built or any process launcher is touched;
2. :func:`install_runner_guard` wraps the single process-launching choke point
   (``framework.core.runner.run_tool`` and the reference imported by
   ``framework.core.adapter_base``) and rejects any command that names one of
   the five binaries.  This also closes the bypass where a caller invokes the
   base ``Adapter.run`` directly instead of the adapter's override.

Local/passive functionality is intentionally preserved: ``build_cmd``,
``parse_output``, artifact readers and target validation keep working — only
process execution is blocked.
"""

from __future__ import annotations

import functools
import logging
import os
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from framework.core.adapter_base import AdapterResult

logger = logging.getLogger(__name__)

_SUBPROCESS_TOOLS = frozenset({"subfinder", "dnsx", "httpx", "katana", "ffuf"})

ACTIVE_SUBPROCESS_DISABLED_REASON = (
    "active subprocess tools are disabled in the public profile: there is no "
    "network egress control for child processes and RequestGuard cannot cover "
    "sockets opened by them"
)


class ActiveSubprocessDisabledError(RuntimeError):
    """Raised when code tries to start one of the disabled subprocess tools."""


@dataclass(frozen=True)
class ActiveToolsDecision:
    allowed: bool
    reason: str = ""


def is_subprocess_tool(tool_name: str) -> bool:
    return tool_name.lower() in _SUBPROCESS_TOOLS


def check_active_subprocess_allowed(
    tool_name: str,
    target: str,
    *,
    path_scope: str | None = None,
) -> ActiveToolsDecision:
    """Return a decision; callers must not start a subprocess unless allowed.

    For the five active recon binaries this is always a denial.  ``target`` and
    ``path_scope`` are accepted only to keep the public API stable; they cannot
    influence the outcome.
    """
    if not is_subprocess_tool(tool_name):
        return ActiveToolsDecision(True)
    return ActiveToolsDecision(False, ACTIVE_SUBPROCESS_DISABLED_REASON)


def active_tool_disabled_result(
    tool_name: str, reason: str = ACTIVE_SUBPROCESS_DISABLED_REASON
) -> AdapterResult:
    """Build the uniform failure result returned by every active-tool adapter."""
    from framework.core.adapter_base import AdapterResult

    return AdapterResult(
        success=False,
        error=f"Active subprocess tool '{tool_name}' is disabled: {reason}",
    )


def subprocess_disabled_result(
    tool_name: str, target: str, **kwargs: object
) -> object | None:
    """Compatibility helper for callers of the previous policy API.

    It can never authorise a launch: the decision is denied for every active
    recon binary regardless of environment, files or flags.
    """
    decision = check_active_subprocess_allowed(
        tool_name, target, path_scope=kwargs.get("path_scope")  # type: ignore[arg-type]
    )
    if decision.allowed:
        return None
    return active_tool_disabled_result(tool_name, decision.reason)


def _command_names_blocked_tool(cmd: Sequence[Any]) -> bool:
    """Detect direct, absolute-path, wrapper-prefixed and symlink-aliased calls."""
    if any(Path(str(part)).name.lower() in _SUBPROCESS_TOOLS for part in cmd):
        return True
    if not cmd:
        return False
    # A symlink or PATH alias with a benign name must not hide a blocked binary.
    first = str(cmd[0])
    try:
        import shutil

        located = shutil.which(first)
    except (OSError, ValueError):
        located = None
    for candidate in (first, located or ""):
        if not candidate:
            continue
        if Path(os.path.realpath(candidate)).name.lower() in _SUBPROCESS_TOOLS:
            return True
    return False


def assert_subprocess_launch_allowed(cmd: Sequence[Any]) -> None:
    """Fail-closed check at the process-launcher level."""
    if _command_names_blocked_tool(cmd):
        name = Path(str(cmd[0])).name if cmd else "unknown"
        raise ActiveSubprocessDisabledError(
            f"Refusing to start disabled subprocess tool '{name}': "
            f"{ACTIVE_SUBPROCESS_DISABLED_REASON}"
        )


def install_runner_guard() -> None:
    """Wrap the process launcher so no code path can start the five binaries.

    The adapters already return before reaching a launcher; this guard is
    defence in depth for direct ``Adapter.run`` calls and for code that imports
    ``run_tool`` from ``framework.core.runner``/``framework.core.adapter_base``.
    Only those five tool names are rejected; other tooling is unaffected.
    """
    import framework.core.adapter_base as adapter_base
    import framework.core.runner as runner

    original = runner.run_tool
    if getattr(original, "_active_tools_guard", False):
        return

    @functools.wraps(original)
    def guarded_run_tool(
        cmd: Sequence[str], timeout: int = 300, check_binary: bool = True
    ) -> Any:
        assert_subprocess_launch_allowed(cmd)
        return original(cmd, timeout=timeout, check_binary=check_binary)

    setattr(guarded_run_tool, "_active_tools_guard", True)
    runner.run_tool = guarded_run_tool
    adapter_base.run_tool = guarded_run_tool
    logger.debug("Active subprocess tools are fail-closed at the runner level")


# Importing the policy (which every active-tool adapter does) installs the
# launcher guard before any adapter can be used.
install_runner_guard()
