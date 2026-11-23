"""False-positive log.

Small append-only record of rejected hypotheses / manual rejections.  It is
used by the hypothesis deduplication chain and by the confirmation manager.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from framework.state_manager.models import Role, utcnow
from framework.paths import get_state_dir

DEFAULT_FP_FILE = "fp_log.json"


class FPLogManager:
    def __init__(self, state_manager: Any | None = None, state_dir: str | Path | None = None,
                 state_file: str = DEFAULT_FP_FILE) -> None:
        self.state = state_manager
        self.state_dir = Path(state_dir) if state_dir is not None else get_state_dir()
        self.state_file = state_file

    def _read(self) -> dict[str, Any]:
        if self.state is not None:
            try:
                data = self.state.read(self.state_file)
                if isinstance(data, dict):
                    return data
            except Exception:
                pass
        try:
            data = json.loads((self.state_dir / self.state_file).read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
            pass
        return {"schema_version": "1-structural", "revision": 0, "entries": []}

    def _write(self, data: dict[str, Any]) -> None:
        if self.state is not None:
            self.state.write(self.state_file, data, Role.RECOVERY,
                             reason="FP log update", skip_invariants=True)
            return
        path = self.state_dir / self.state_file
        path.parent.mkdir(parents=True, exist_ok=True)
        staging = path.with_name(f".{path.name}.staging.tmp")
        staging.write_text(json.dumps(data, indent=2, default=str), encoding="utf-8")
        try:
            path.parent.chmod(0o700)
            staging.chmod(0o600)
        except OSError:
            pass
        os.replace(staging, path)
        try:
            path.chmod(0o600)
        except OSError:
            pass

    def get_all(self) -> list[dict[str, Any]]:
        entries = self._read().get("entries", [])
        return [entry for entry in entries if isinstance(entry, dict)] if isinstance(entries, list) else []

    def add_fp(self, hypothesis_id: str, fp_type: str, reason: str = "",
               signature: str | None = None, **extra: Any) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "hypothesis_id": hypothesis_id,
            "task_id": hypothesis_id,
            "signature": signature or f"{fp_type}:{hypothesis_id}",
            "type": fp_type,
            "fp_type": fp_type,
            "reason": reason,
            "recorded_at": utcnow(),
        }
        entry.update(extra)
        data = self._read()
        entries = data.get("entries")
        if not isinstance(entries, list):
            entries = []
        entries.append(entry)
        data["entries"] = entries
        self._write(data)
        return entry

    # Explicit alias used by some call sites.
    record = add_fp

    def get_signatures(self) -> set[str]:
        return {
            entry["signature"]
            for entry in self.get_all()
            if isinstance(entry.get("signature"), str) and entry["signature"]
        }
