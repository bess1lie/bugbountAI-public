from __future__ import annotations

import tempfile
from typing import Any

from framework.core.adapter_base import Adapter, AdapterResult
from framework.governance.active_tools_policy import active_tool_disabled_result


class DnsxAdapter(Adapter):
    capability_id = "dns_resolution"
    tool_name = "dnsx"
    description = "DNS resolution and record retrieval via dnsx"
    _tmp_input: str | None = None


    def build_cmd(self, target: str, **kwargs: Any) -> list[str]:
        with tempfile.NamedTemporaryFile(mode="w", delete=False, suffix=".txt") as f:
            f.write(target)
            self._tmp_input = f.name
        cmd = ["dnsx", "-l", self._tmp_input, "-json", "-silent"]
        if kwargs.get("a", True):
            cmd.append("-a")
        if kwargs.get("aaaa"):
            cmd.append("-aaaa")
        if kwargs.get("cname"):
            cmd.append("-cname")
        return cmd

    def run(self, target: str, timeout: int = 120, **kwargs: Any) -> AdapterResult:
        # Public profile: no egress control for child processes and RequestGuard
        # cannot see their sockets. Return before build_cmd/run_tool — flags,
        # env vars and attestations cannot enable this binary.
        return active_tool_disabled_result(self.tool_name)

    def validate_target(self, target: str) -> bool:
        return "." in target
