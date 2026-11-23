from __future__ import annotations

import json
import logging
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from typing import Any

from framework.paths import get_workspace_dir, secure_directory

logger = logging.getLogger(__name__)


@dataclass
class CallbackInteraction:
    interaction_type: str
    source: str
    timestamp: str
    data: dict[str, Any] = field(default_factory=dict)
    interaction_id: str = ""


class CallbackHandler(BaseHTTPRequestHandler):
    server_instance: CallbackServer | None = None
    confirmation_manager: Any | None = None

    def do_GET(self) -> None:
        if self.server_instance:
            interaction = CallbackInteraction(
                interaction_type="http_get",
                source=self.client_address[0],
                timestamp=datetime.now(timezone.utc).isoformat(),
                data={
                    "path": self.path,
                    "headers": dict(self.headers),
                },
                interaction_id=f"cb_{int(time.time())}_{self.client_address[0]}",
            )
            self.server_instance._record_interaction(interaction)
            self._log_interaction(interaction)

        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"ok")

    def do_POST(self) -> None:
        content_length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_length) if content_length > 0 else b""
        body_str = body.decode("utf-8", errors="replace")

        if self.server_instance:
            # Handle Telegram callback
            if "callback_query" in body_str:
                try:
                    import json
                    data = json.loads(body_str)
                    callback_query = data.get("callback_query", {})
                    callback_data = callback_query.get("data", "")
                    
                    if callback_data.startswith("confirm_yes:") or callback_data.startswith("confirm_no:"):
                        action, task_id = callback_data.split(":", 1)
                        approved = action == "confirm_yes"
                        
                        if self.confirmation_manager:
                            self.confirmation_manager.handle_confirmation(task_id, approved)
                            logger.info("Telegram callback handled: %s for task %s", action, task_id)
                except Exception as e:
                    logger.error("Failed to handle Telegram callback: %s", e)

            interaction = CallbackInteraction(
                interaction_type="http_post",
                source=self.client_address[0],
                timestamp=datetime.now(timezone.utc).isoformat(),
                data={
                    "path": self.path,
                    "headers": dict(self.headers),
                    "body": body_str,
                },
                interaction_id=f"cb_{int(time.time())}_{self.client_address[0]}",
            )
            self.server_instance._record_interaction(interaction)
            self._log_interaction(interaction)

        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"ok")

    def _log_interaction(self, interaction: CallbackInteraction) -> None:
        logger.info(
            "OOB callback: %s from %s at %s - %s",
            interaction.interaction_type,
            interaction.source,
            interaction.timestamp,
            interaction.data.get("path", "/"),
        )

    def log_message(self, format: str, *args: Any) -> None:
        logger.debug("Callback HTTP: %s", format % args)


class CallbackServer:
    def __init__(self, host: str = "0.0.0.0", port: int = 8888, data_dir: str | Path | None = None, confirmation_manager: Any = None):
        self.host = host
        self.port = port
        self.data_dir = secure_directory(
            data_dir if data_dir is not None else get_workspace_dir() / "callbacks"
        )
        self._interactions: list[CallbackInteraction] = []
        self._lock = threading.Lock()
        self._server: HTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._running = False
        self._started_at: str = ""
        self.confirmation_manager = confirmation_manager

    def start(self) -> None:
        if self._running:
            logger.warning("CallbackServer: already running on %s:%d", self.host, self.port)
            return

        CallbackHandler.server_instance = self
        CallbackHandler.confirmation_manager = self.confirmation_manager
        self._server = HTTPServer((self.host, self.port), CallbackHandler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        self._running = True
        self._started_at = datetime.now(timezone.utc).isoformat()
        logger.info("CallbackServer: started on %s:%d", self.host, self.port)

    def stop(self) -> None:
        if self._server:
            self._server.shutdown()
            self._server = None
        self._running = False
        logger.info("CallbackServer: stopped")

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def callback_url(self) -> str:
        return f"http://{self.host}:{self.port}/"

    def _record_interaction(self, interaction: CallbackInteraction) -> None:
        with self._lock:
            self._interactions.append(interaction)
            self._persist_interaction(interaction)

    def get_interactions(self, since: str | None = None) -> list[CallbackInteraction]:
        with self._lock:
            if not since:
                return list(self._interactions)
            return [
                i for i in self._interactions
                if i.timestamp >= since
            ]

    def get_interactions_by_type(self, interaction_type: str) -> list[CallbackInteraction]:
        with self._lock:
            return [i for i in self._interactions if i.interaction_type == interaction_type]

    def clear_interactions(self) -> None:
        with self._lock:
            self._interactions.clear()

    def interaction_count(self) -> int:
        with self._lock:
            return len(self._interactions)

    def has_interactions_since(self, since: str) -> bool:
        return len(self.get_interactions(since=since)) > 0

    def has_interaction_matching(self, pattern: str, field: str = "path") -> bool:
        with self._lock:
            for i in self._interactions:
                val = i.data.get(field, "")
                if isinstance(val, str) and pattern in val:
                    return True
                if isinstance(val, dict):
                    for v in val.values():
                        if isinstance(v, str) and pattern in v:
                            return True
            return False

    def wait_for_interaction(self, timeout: float = 15.0, poll_interval: float = 0.5) -> list[CallbackInteraction]:
        before = len(self._interactions)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._lock:
                if len(self._interactions) > before:
                    return self._interactions[before:]
            time.sleep(poll_interval)
        return []

    def _persist_interaction(self, interaction: CallbackInteraction) -> None:
        fpath = self.data_dir / f"callback_{interaction.interaction_id}.json"
        try:
            fpath.write_text(json.dumps({
                "interaction_id": interaction.interaction_id,
                "type": interaction.interaction_type,
                "source": interaction.source,
                "timestamp": interaction.timestamp,
                "data": interaction.data,
            }, indent=2))
            try:
                fpath.chmod(0o600)
            except OSError:
                pass
        except Exception as e:
            logger.warning("CallbackServer: failed to persist interaction: %s", e)

    def stats(self) -> dict[str, Any]:
        with self._lock:
            types: dict[str, int] = {}
            for i in self._interactions:
                types[i.interaction_type] = types.get(i.interaction_type, 0) + 1
            return {
                "total_interactions": len(self._interactions),
                "by_type": types,
                "running": self._running,
                "started_at": self._started_at,
                "host": self.host,
                "port": self.port,
                "callback_url": self.callback_url,
            }
