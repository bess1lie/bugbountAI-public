from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


class NotificationMode(str, Enum):
    NORMAL = "normal"
    VERBOSE = "verbose"


@dataclass
class NotificationConfig:
    enabled: bool = True
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    notification_mode: NotificationMode = NotificationMode.NORMAL
    notify_low: bool = False
    notify_medium: bool = True
    notify_high: bool = True
    notify_critical: bool = True
    notify_pipeline: bool = True
    notify_checkpoint: bool = True
    notify_reports: bool = True
    batch_interval_seconds: int = 1800
    retry_count: int = 3
    retry_delay_seconds: float = 1.0
    timeout_seconds: float = 5.0
    rate_limit_per_minute: int = 20
    dedup_window_seconds: int = 300
    max_message_length: int = 4000

    @classmethod
    def from_env(cls, env_file: str | Path | None = None) -> NotificationConfig:
        # Default to .env if no file provided
        target_env = env_file or ".env"
        cls._load_env_file(target_env)

        mode_str = os.getenv("NOTIFICATION_MODE", "normal").lower()
        try:
            mode = NotificationMode(mode_str)
        except ValueError:
            mode = NotificationMode.NORMAL

        return cls(
            enabled=os.getenv("NOTIFICATIONS_ENABLED", "true").lower() == "true",
            telegram_bot_token=os.getenv("TELEGRAM_BOT_TOKEN", ""),
            telegram_chat_id=os.getenv("TELEGRAM_CHAT_ID", ""),
            notification_mode=mode,
            notify_low=os.getenv("NOTIFY_LOW", "false").lower() == "true",
            notify_medium=os.getenv("NOTIFY_MEDIUM", "true").lower() == "true",
            notify_high=os.getenv("NOTIFY_HIGH", "true").lower() == "true",
            notify_critical=os.getenv("NOTIFY_CRITICAL", "true").lower() == "true",
            notify_pipeline=os.getenv("NOTIFY_PIPELINE", "false").lower() == "true",
            notify_checkpoint=os.getenv("NOTIFY_CHECKPOINT", "false").lower() == "true",
            notify_reports=os.getenv("NOTIFY_REPORTS", "true").lower() == "true",
            batch_interval_seconds=int(os.getenv("BATCH_INTERVAL_SECONDS", "1800")),
            retry_count=int(os.getenv("NOTIFICATION_RETRY_COUNT", "3")),
            retry_delay_seconds=float(os.getenv("NOTIFICATION_RETRY_DELAY", "1.0")),
            timeout_seconds=float(os.getenv("NOTIFICATION_TIMEOUT", "10.0")),
            rate_limit_per_minute=int(os.getenv("RATE_LIMIT_PER_MINUTE", "20")),
            dedup_window_seconds=int(os.getenv("DEDUP_WINDOW_SECONDS", "300")),
            max_message_length=int(os.getenv("MAX_MESSAGE_LENGTH", "4000")),
        )

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> NotificationConfig:
        mode_str = str(data.get("notification_mode", "normal")).lower()
        try:
            mode = NotificationMode(mode_str)
        except ValueError:
            mode = NotificationMode.NORMAL

        return cls(
            enabled=data.get("enabled", True),
            telegram_bot_token=data.get("telegram_bot_token", ""),
            telegram_chat_id=data.get("telegram_chat_id", ""),
            notification_mode=mode,
            notify_low=data.get("notify_low", False),
            notify_medium=data.get("notify_medium", True),
            notify_high=data.get("notify_high", True),
            notify_critical=data.get("notify_critical", True),
            notify_pipeline=data.get("notify_pipeline", False),
            notify_checkpoint=data.get("notify_checkpoint", False),
            notify_reports=data.get("notify_reports", True),
            batch_interval_seconds=data.get("batch_interval_seconds", 1800),
            retry_count=data.get("retry_count", 3),
            retry_delay_seconds=data.get("retry_delay_seconds", 1.0),
            timeout_seconds=data.get("timeout_seconds", 10.0),
            rate_limit_per_minute=data.get("rate_limit_per_minute", 20),
            dedup_window_seconds=data.get("dedup_window_seconds", 300),
            max_message_length=data.get("max_message_length", 4000),
        )

    @staticmethod
    def _load_env_file(env_file: str | Path) -> None:
        env_path = Path(env_file)
        if not env_path.exists():
            logger.warning("Environment file not found: %s", env_path)
            return

        try:
            with open(env_path) as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    if "=" in line:
                        key, value = line.split("=", 1)
                        key = key.strip()
                        value = value.strip().strip('"').strip("'")
                        os.environ[key] = value
        except Exception as e:
            logger.error("Failed to load environment file: %s", e)

    def is_valid(self) -> bool:
        return bool(self.telegram_bot_token and self.telegram_chat_id)

    def should_notify_severity(self, severity: str) -> bool:
        severity_lower = severity.lower()
        if severity_lower == "critical":
            return self.notify_critical
        if severity_lower == "high":
            return self.notify_high
        if severity_lower == "medium":
            return self.notify_medium
        if severity_lower == "low":
            return self.notify_low
        return True
