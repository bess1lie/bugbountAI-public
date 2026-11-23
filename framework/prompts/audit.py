from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from framework.prompts.models import PromptAuditEntry
from framework.paths import get_logs_dir, secure_directory

logger = logging.getLogger(__name__)


class PromptAudit:
    _instance: PromptAudit | None = None

    def __init__(self, audit_dir: str | Path | None = None):
        self._audit_dir = Path(audit_dir if audit_dir is not None else get_logs_dir() / "prompts")
        self._audit_dir = secure_directory(self._audit_dir)
        self._audit_path = self._audit_dir / "prompt_audit.log"
        self._entries: list[PromptAuditEntry] = []
        PromptAudit._instance = self

    @classmethod
    def get_instance(cls) -> PromptAudit:
        if cls._instance is None:
            cls._instance = cls()
        return cls._instance

    @classmethod
    def reset_instance(cls) -> None:
        cls._instance = None

    def log(
        self,
        action: str,
        prompt_id: str,
        actor: str = "system",
        **details: Any,
    ) -> None:
        entry = PromptAuditEntry(
            timestamp=datetime.now(timezone.utc).isoformat(),
            action=action,
            prompt_id=prompt_id,
            actor=actor,
            details=details,
        )
        self._entries.append(entry)
        self._append_to_log(entry)
        logger.debug("PromptAudit: %s %s by %s", action, prompt_id, actor)

    def log_register(self, prompt_id: str, actor: str = "system", **details: Any) -> None:
        self.log("REGISTER", prompt_id, actor, **details)

    def log_deregister(self, prompt_id: str, actor: str = "system", **details: Any) -> None:
        self.log("DEREGISTER", prompt_id, actor, **details)

    def log_deprecate(self, prompt_id: str, actor: str = "system", **details: Any) -> None:
        self.log("DEPRECATE", prompt_id, actor, **details)

    def log_render(self, prompt_id: str, actor: str = "system", **details: Any) -> None:
        self.log("RENDER", prompt_id, actor, **details)

    def log_override(self, prompt_id: str, actor: str = "system", **details: Any) -> None:
        self.log("OVERRIDE", prompt_id, actor, **details)

    def log_cache_clear(self, prompt_id: str, actor: str = "system", **details: Any) -> None:
        self.log("CACHE_CLEAR", prompt_id, actor, **details)

    def log_export(self, prompt_id: str, actor: str = "system", **details: Any) -> None:
        self.log("EXPORT", prompt_id, actor, **details)

    def _append_to_log(self, entry: PromptAuditEntry) -> None:
        try:
            with open(str(self._audit_path), "a") as f:
                f.write(entry.to_log_line() + "\n")
            try:
                self._audit_path.chmod(0o600)
            except OSError:
                pass
        except OSError as e:
            logger.warning("PromptAudit: failed to write audit log: %s", e)

    def get_trail(self, limit: int = 100) -> list[PromptAuditEntry]:
        return list(self._entries[-limit:])

    def get_trail_for_prompt(self, prompt_id: str, limit: int = 100) -> list[PromptAuditEntry]:
        matching = [e for e in self._entries if e.prompt_id == prompt_id]
        return matching[-limit:]

    def load_from_disk(self) -> list[PromptAuditEntry]:
        if not self._audit_path.exists():
            return []
        entries: list[PromptAuditEntry] = []
        try:
            with open(str(self._audit_path)) as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        entries.append(PromptAuditEntry.from_log_line(line))
                    except (json.JSONDecodeError, KeyError):
                        continue
        except OSError as e:
            logger.warning("PromptAudit: failed to read audit log: %s", e)
        return entries

    def summary(self) -> dict[str, Any]:
        action_counts: dict[str, int] = {}
        for entry in self._entries:
            action_counts[entry.action] = action_counts.get(entry.action, 0) + 1
        return {
            "total_entries": len(self._entries),
            "by_action": action_counts,
        }

    def clear(self) -> None:
        self._entries.clear()
