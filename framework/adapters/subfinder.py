from __future__ import annotations

from typing import Any

from framework.core.adapter_base import Adapter, AdapterResult
from framework.governance.active_tools_policy import active_tool_disabled_result


class SubfinderAdapter(Adapter):
    capability_id = "subdomain_enumeration"
    tool_name = "subfinder"
    description = "Passive subdomain discovery via subfinder"

    def build_cmd(self, target: str, **kwargs: Any) -> list[str]:
        cmd = ["subfinder", "-d", target, "-json", "-silent"]
        if kwargs.get("recursive"):
            cmd.extend(["-recursive"])
        if kwargs.get("all_sources"):
            cmd.extend(["-all"])
        return cmd

    def validate_target(self, target: str) -> bool:
        return "." in target and not target.startswith(("http://", "https://"))

    def run(self, target: str, timeout: int = 120, **kwargs: Any) -> AdapterResult:
        # Public profile: no egress control for child processes and RequestGuard
        # cannot see their sockets. Return before build_cmd/run_tool — flags,
        # env vars and attestations cannot enable this binary.
        return active_tool_disabled_result(self.tool_name)
