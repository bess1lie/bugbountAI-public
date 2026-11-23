from __future__ import annotations

import hashlib
import json
import logging
import os
from pathlib import Path
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

from framework.core.adapter_base import Adapter, AdapterResult
from framework.governance.active_tools_policy import active_tool_disabled_result
from framework.governance.request_guard import (
    OutOfScopeError,
    get_request_guard,
    guarded_httpx_client,
)

logger = logging.getLogger(__name__)

class KatanaAdapter(Adapter):
    capability_id = "content_discovery"
    tool_name = "katana"
    description = "Web crawling and endpoint discovery via katana"

    def parse_output(self, stdout: str) -> list[dict[str, Any]]:
        results = []
        for i, line in enumerate(stdout.splitlines()):
            if i >= 500:
                break
            line = line.strip()
            if not line:
                continue
            try:
                results.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return results

    def build_cmd(self, target: str, **kwargs: Any) -> list[str]:
        url = self._ensure_url(target)
        username = os.getenv("HACKERONE_USERNAME", "opencode_hunter")
        cmd = ["katana", "-u", url, "-silent", "-jsonl", "-H", f"X-Hackerone: {username}"]
        headers = kwargs.get("headers")
        if headers and isinstance(headers, dict):
            for k, v in headers.items():
                if k.lower() != "user-agent" and k.lower() != "cookie":
                    cmd.extend(["-H", f"{k}: {v}"])
            cookie = headers.get("Cookie") or headers.get("cookie")
            if cookie:
                cmd.extend(["-H", f"Cookie: {cookie}"])
        if kwargs.get("depth"):
            cmd.extend(["-d", str(kwargs["depth"])])
        if kwargs.get("known_files"):
            cmd.append("-known-files")
        return cmd

    def validate_target(self, target: str) -> bool:
        parsed = urlparse(target)
        return parsed.scheme in ("http", "https") and bool(parsed.hostname)

    def run(self, target: str, timeout: int = 120, **kwargs: Any) -> AdapterResult:
        # Public profile: no egress control for child processes and RequestGuard
        # cannot see their sockets. Return before build_cmd/run_tool — flags,
        # env vars and attestations cannot enable this binary. Artifact parsing
        # stays available through _collect_javascript_from_artifact().
        return active_tool_disabled_result(self.tool_name)

    def _collect_javascript_from_artifact(self, artifact_path: str, target: str) -> None:
        import json
        from urllib.parse import urlparse
        js_dir = Path("workspace/javascript")
        js_dir.mkdir(parents=True, exist_ok=True)
        
        target_domain = urlparse(f"https://{target}" if "://" not in target else target).netloc
        
        collected_count = 0
        max_downloads = 30
        try:
            with open(artifact_path) as f:
                for line in f:
                    if collected_count >= max_downloads:
                        break
                    if not line.strip():
                        continue
                    try:
                        data = json.loads(line)
                        req = data.get("request", {}) if isinstance(data, dict) else {}
                        url = req.get("endpoint", "") or data.get("endpoint", "")
                        if not url or not url.endswith(".js"):
                            continue
                        parsed = urlparse(url)
                        if not parsed.netloc.endswith(target_domain):
                            continue
                        
                        content = self._download_js(url)
                        if content:
                            sha256 = hashlib.sha256(content.encode()).hexdigest()
                            js_file = js_dir / f"{sha256}.js"
                            
                            if not js_file.exists():
                                js_file.write_text(content)
                                
                                metadata = {
                                    "url": url,
                                    "hash": sha256,
                                    "size": len(content),
                                    "collected_at": datetime.now(timezone.utc).isoformat(),
                                    "target": target,
                                    "content_type": "application/javascript",
                                }
                                meta_file = js_dir / f"{sha256}.json"
                                meta_file.write_text(json.dumps(metadata, indent=2))
                                collected_count += 1
                    except json.JSONDecodeError:
                        continue
        except OutOfScopeError:
            raise
        except Exception as e:
            logger.error("KatanaAdapter: failed to collect JS from artifact: %s", e)
            
        logger.info("KatanaAdapter: collected %d new JS files (max %d)", collected_count, max_downloads)

    def _download_js(self, url: str) -> str | None:
        get_request_guard().check_url(url)
        try:
            with guarded_httpx_client(timeout=10, follow_redirects=True) as client:
                resp = client.get(url)
                if resp.status_code == 200:
                    return resp.text
        except OutOfScopeError:
            raise
        except Exception as e:
            logger.debug("KatanaAdapter: failed to download JS %s: %s", url, e)
        return None
