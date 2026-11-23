from __future__ import annotations

import os
from typing import Any
from urllib.parse import urlparse

from framework.core.adapter_base import Adapter, AdapterResult
from framework.governance.active_tools_policy import active_tool_disabled_result


class HttpxAdapter(Adapter):
    capability_id = "http_probing"
    tool_name = "httpx"
    description = "HTTP service probing and technology detection via httpx"

    def build_cmd(self, target: str, **kwargs: Any) -> list[str]:
        url = self._ensure_url(target)
        username = os.getenv("HACKERONE_USERNAME", "opencode_hunter")
        cmd = [
            "httpx", "-u", url, "-silent",
            "-status-code", "-title", "-tech-detect",
            "-content-length", "-web-server", "-json",
            "-timeout", str(kwargs.get("timeout", 10)),
            "-H", f"X-Hackerone: {username}"
        ]
        headers = kwargs.get("headers")
        if headers and isinstance(headers, dict):
            for k, v in headers.items():
                if k.lower() != "user-agent":
                    cmd.extend(["-H", f"{k}: {v}"])
        ua = kwargs.get("user_agent") or (headers.get("User-Agent") if headers else None)
        if ua:
            cmd.extend(["-H", f"User-Agent: {ua}"])
        if kwargs.get("follow_redirects"):
            cmd.append("-follow-redirects")
        return cmd

    def validate_target(self, target: str) -> bool:
        parsed = urlparse(target)
        return parsed.scheme in ("http", "https") and bool(parsed.hostname)

    def run(self, target: str, timeout: int = 120, **kwargs: Any) -> AdapterResult:
        # Public profile: no egress control for child processes and RequestGuard
        # cannot see their sockets. Return before build_cmd/run_tool — flags,
        # env vars and attestations cannot enable this binary.
        return active_tool_disabled_result(self.tool_name)
