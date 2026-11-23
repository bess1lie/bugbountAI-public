from __future__ import annotations

import os
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from framework.core.adapter_base import Adapter, AdapterResult
from framework.governance.active_tools_policy import active_tool_disabled_result

_BUILTIN_WORDLIST = [
    "admin", "api", "login", "logout", "register", "signup", "signin",
    "dashboard", "profile", "account", "settings", "config", "backup",
    "test", "dev", "staging", "debug", "status", "health", "metrics",
    "graphql", "swagger", "openapi", "docs", "help", "support",
    "upload", "download", "export", "import", "assets", "static",
    "css", "js", "images", "img", "fonts", "robots.txt", "sitemap.xml",
    ".git", ".env", ".aws", ".htaccess", "wp-admin", "phpinfo.php",
    "console", "shell", "cron", "log", "logs", "tmp", "temp",
    "vendor", "node_modules", "src", "lib", "bin", "build", "dist",
]


def _resolve_wordlist(wordlist_arg: str | None = None) -> str:
    # An explicitly configured wordlist must be used verbatim; silently
    # replacing it with the built-in list hides misconfiguration.
    if wordlist_arg:
        return wordlist_arg

    search_paths = [
        Path("wordlists/common.txt"),
        Path("assets/wordlists/common.txt"),
        Path("configs/wordlist.txt"),
        Path("/usr/share/seclists/Discovery/Web-Content/common.txt"),
        Path("/usr/share/wordlists/dirb/common.txt"),
        Path("/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt"),
    ]

    for p in search_paths:
        if p.exists():
            return str(p.resolve())

    tmp_path = Path("/tmp/ffuf_common.txt")
    if not tmp_path.exists():
        tmp_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path.write_text("\n".join(_BUILTIN_WORDLIST))
    return str(tmp_path)


class FfufAdapter(Adapter):
    capability_id = "fuzzing"
    tool_name = "ffuf"
    description = "Web fuzzing and directory brute-force via ffuf"

    def build_cmd(self, target: str, **kwargs: Any) -> list[str]:
        url = self._ensure_url(target)
        wordlist = _resolve_wordlist(kwargs.get("wordlist"))
        username = os.getenv("HACKERONE_USERNAME", "opencode_hunter")
        cmd = [
            "ffuf", "-u", f"{url}/FUZZ",
            "-w", wordlist,
            "-H", f"X-Hackerone: {username}",
            "-json",
            "-s",
        ]
        headers = kwargs.get("headers")
        if headers and isinstance(headers, dict):
            for k, v in headers.items():
                if k.lower() != "user-agent":
                    cmd.extend(["-H", f"{k}: {v}"])
        if kwargs.get("recursive"):
            cmd.extend(["-recursion"])
        if kwargs.get("mc"):
            cmd.extend(["-mc", str(kwargs["mc"])])
        if kwargs.get("fc"):
            cmd.extend(["-fc", str(kwargs["fc"])])
        if kwargs.get("fs"):
            cmd.extend(["-fs", str(kwargs["fs"])])
        return cmd

    def validate_target(self, target: str) -> bool:
        parsed = urlparse(target)
        return parsed.scheme in ("http", "https") and bool(parsed.hostname)

    def parse_output(self, stdout: str) -> list[dict[str, Any]]:
        results = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            import json
            try:
                parsed = json.loads(line)
                if "input" in parsed and "FUZZ" in str(parsed.get("input", {})):
                    parsed["input"]["FUZZ"] = parsed["input"].pop("FUZZ")
                results.append(parsed)
            except json.JSONDecodeError:
                continue
        return results

    def run(self, target: str, timeout: int = 300, **kwargs: Any) -> AdapterResult:
        # Public profile: no egress control for child processes and RequestGuard
        # cannot see their sockets. Return before build_cmd/run_tool — flags,
        # env vars and attestations cannot enable this binary.
        return active_tool_disabled_result(self.tool_name)
