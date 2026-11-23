from __future__ import annotations

import json
import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from framework.core.runner import run_tool, ToolNotFoundError, ToolTimeoutError
from framework.paths import get_artifacts_dir

logger = logging.getLogger(__name__)


@dataclass
class AdapterResult:
    success: bool
    data: list[dict[str, Any]] = field(default_factory=list)
    raw_stdout: str = ""
    error: str | None = None
    artifact_path: str | None = None
    duration_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "success": self.success,
            "data": self.data,
            "error": self.error,
            "artifact_path": self.artifact_path,
            "duration_seconds": self.duration_seconds,
        }


class AdapterError(Exception):
    pass


class Adapter(ABC):
    capability_id: str = ""
    tool_name: str = ""
    description: str = ""

    def __init__(self, artifacts_dir: str | Path | None = None):
        self.artifacts_dir = Path(artifacts_dir if artifacts_dir is not None else get_artifacts_dir())
        self.artifacts_dir.mkdir(parents=True, exist_ok=True)

    @abstractmethod
    def build_cmd(self, target: str, **kwargs: Any) -> list[str]:
        ...

    def parse_output(self, stdout: str) -> list[dict[str, Any]]:
        results = []
        for line in stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                results.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return results

    def save_artifact(self, target: str, stdout: str, run_id: str) -> str:
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        safe_target = target.replace("/", "_").replace(":", "_")
        fname = f"{self.tool_name}_{safe_target}_{timestamp}_{run_id}.jsonl"
        fpath = self.artifacts_dir / fname
        fpath.write_text(stdout)
        return str(fpath)

    def _ensure_url(self, target: str) -> str:
        if target.startswith(("http://", "https://")):
            return target
        return f"https://{target}"

    def validate_target(self, target: str) -> bool:
        return bool(target and len(target.strip()) > 0)

    def run(self, target: str, timeout: int = 120, **kwargs: Any) -> AdapterResult:
        import time

        if not self.validate_target(target):
            return AdapterResult(success=False, error=f"Invalid target: {target}")

        cmd = self.build_cmd(target, **kwargs)
        run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")

        logger.info("[%s] Running %s on %s", run_id, self.tool_name, target)
        start = time.monotonic()

        try:
            result = run_tool(cmd, timeout=timeout)
        except ToolNotFoundError as e:
            return AdapterResult(success=False, error=str(e))
        except ToolTimeoutError as e:
            return AdapterResult(success=False, error=str(e))

        elapsed = time.monotonic() - start
        data = self.parse_output(result.stdout)
        artifact_path = self.save_artifact(target, result.stdout, run_id)

        # Free the subprocess stdout buffer — artifact is on disk
        raw_for_success = "" if result.returncode == 0 else result.stderr
        try:
            result.stdout = ""
            if hasattr(result, '_stdout_buff'):
                result._stdout_buff = None
        except Exception:
            pass

        success = result.returncode == 0
        if not success and not data:
            # If tool failed and produced no data, it's a real failure
            return AdapterResult(
                success=False,
                error=f"Tool exited with code {result.returncode}: {result.stderr}",
                raw_stdout=raw_for_success,
                artifact_path=artifact_path,
                duration_seconds=elapsed,
            )

        return AdapterResult(
            success=success,
            data=data,
            raw_stdout=raw_for_success,
            artifact_path=artifact_path,
            duration_seconds=elapsed,
        )
