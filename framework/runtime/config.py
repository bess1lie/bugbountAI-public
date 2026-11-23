from __future__ import annotations

import os
import json
import logging
from pathlib import Path
from dataclasses import dataclass
from typing import Any, Dict, Optional
from enum import Enum

logger = logging.getLogger(__name__)

class AIProvider(str, Enum):
    GEMMA = "gemma"
    OPENAI = "openai"
    ANTHROPIC = "anthropic"
    LOCAL = "local"

@dataclass(frozen=True)
class ConcurrencyConfig:
    max_workers: int = 5
    batch_size: int = 10
    timeout: int = 30

@dataclass(frozen=True)
class RetryConfig:
    max_attempts: int = 3
    base_delay: float = 1.0
    max_delay: float = 60.0

@dataclass(frozen=True)
class CooldownConfig:
    default_cooldown: int = 3600
    min_cooldown: int = 60
    max_cooldown: int = 86400

@dataclass(frozen=True)
class TelemetryConfig:
    enabled: bool = True
    interval: int = 60
    retention_days: int = 7

@dataclass(frozen=True)
class NotificationConfig:
    enabled: bool = True
    provider: str = "telegram"
    min_severity: str = "info"
    batch_interval: int = 1800

@dataclass(frozen=True)
class ApprovalConfig:
    enabled: bool = True
    default_expiry_hours: int = 24
    auto_reject_after: int = 48

@dataclass(frozen=True)
class RuntimeConfig:
    # Core Infrastructure
    concurrency: ConcurrencyConfig = ConcurrencyConfig()
    retry: RetryConfig = RetryConfig()
    cooldown: CooldownConfig = CooldownConfig()
    
    # AI & Providers
    ai_provider: AIProvider = AIProvider.GEMMA
    api_key: Optional[str] = None
    
    # Operational
    telemetry: TelemetryConfig = TelemetryConfig()
    notification: NotificationConfig = NotificationConfig()
    approval: ApprovalConfig = ApprovalConfig()
    
    # General
    log_level: str = "INFO"
    env: str = "development"
    version: str = "1.0.0"

class ConfigError(Exception):
    """Raised when configuration is invalid."""
    pass

class ConfigurationManager:
    """
    Manages the loading, validation, and distribution of runtime configuration.
    Ensures immutability after initialization.
    """
    def __init__(self, config_file: Optional[str] = "config.json", env_file: Optional[str] = ".env"):
        self._config: Optional[RuntimeConfig] = None
        self._load_config(config_file, env_file)

    def _load_config(self, config_file: Optional[str], env_file: Optional[str]) -> None:
        # 1. Start with defaults
        final_config_dict = self._get_defaults()

        # 2. Load from config file
        if config_file:
            path = Path(config_file)
            if path.exists():
                try:
                    with open(path, "r") as f:
                        file_data = json.load(f)
                    if not isinstance(file_data, dict):
                        raise ConfigError(
                            f"Configuration file '{path}' must contain a JSON object; "
                            "copy configs/config.example.json and adapt it."
                        )
                    self._merge_dict(final_config_dict, file_data)
                except json.JSONDecodeError as exc:
                    # Do not echo file contents: they may contain credentials.
                    raise ConfigError(
                        f"Invalid JSON in configuration file '{path}' "
                        f"(line {exc.lineno}, column {exc.colno}). "
                        "Fix the file or remove it to use built-in defaults."
                    ) from exc
                except OSError as exc:
                    raise ConfigError(
                        f"Cannot read configuration file '{path}': {exc.strerror or 'permission denied'}."
                    ) from exc

        # 3. Override with .env
        if env_file:
            path = Path(env_file)
            if path.exists():
                try:
                    with open(path, "r") as f:
                        for line in f:
                            line = line.strip()
                            if not line or line.startswith("#") or "=" not in line:
                                continue
                            key, value = line.split("=", 1)
                            # Simple mapping from ENV_VAR to config path (e.g., CONCURRENCY_MAX_WORKERS)
                            self._apply_env_override(final_config_dict, key.strip(), value.strip().strip('"').strip("'"))
                except OSError as exc:
                    raise ConfigError(
                        f"Cannot read environment file '{path}': {exc.strerror or 'permission denied'}."
                    ) from exc

        # 4. Override with OS environment variables
        # We scan for keys that match our config structure (e.g., RUNTIME_CONCURRENCY_MAX_WORKERS)
        for key, value in os.environ.items():
            if key.startswith("RUNTIME_"):
                self._apply_env_override(final_config_dict, key, value)

        # 5. Validate and Freeze
        try:
            self._config = self._validate_and_create(final_config_dict)
        except Exception as e:
            logger.critical("ConfigurationManager: validation failed: %s", e)
            raise ConfigError(
                f"Invalid configuration: {e}. Check RUNTIME_* environment variables "
                "and the values in your configuration file; no secrets are printed here."
            ) from e

    def _get_defaults(self) -> Dict[str, Any]:
        # Mirror the dataclass defaults
        return {
            "concurrency": {"max_workers": 5, "batch_size": 10, "timeout": 30},
            "retry": {"max_attempts": 3, "base_delay": 1.0, "max_delay": 60.0},
            "cooldown": {"default_cooldown": 3600, "min_cooldown": 60, "max_cooldown": 86400},
            "ai_provider": "gemma",
            "api_key": None,
            "telemetry": {"enabled": True, "interval": 60, "retention_days": 7},
            "notification": {"enabled": True, "provider": "telegram", "min_severity": "info", "batch_interval": 1800},
            "approval": {"enabled": True, "default_expiry_hours": 24, "auto_reject_after": 48},
            "log_level": "INFO",
            "env": "development",
            "version": "1.0.0"
        }

    def _merge_dict(self, base: Dict[str, Any], override: Dict[str, Any]) -> None:
        for k, v in override.items():
            if isinstance(v, dict) and k in base and isinstance(base[k], dict):
                self._merge_dict(base[k], v)
            else:
                base[k] = v

    def _apply_env_override(self, config: Dict[str, Any], key: str, value: str) -> None:
        # Normalize key: RUNTIME_CONCURRENCY_MAX_WORKERS -> concurrency.max_workers
        norm_key = key.lower()
        if norm_key.startswith("runtime_"):
            norm_key = norm_key[8:]
        
        parts = norm_key.split("_")
        
        # Try to find a matching path in the config dict
        # Example: "concurrency_max_workers" -> config["concurrency"]["max_workers"]
        for section in config:
            if isinstance(config[section], dict) and parts[0] == section:
                sub_key = "_".join(parts[1:])
                # Try to find the actual field name (convert snake_case to matches)
                if sub_key in config[section]:
                    config[section][sub_key] = self._cast_value(value)
                    return
        
        # If not in a section, try top level
        if norm_key in config:
            config[norm_key] = self._cast_value(value)

    def _cast_value(self, value: str) -> Any:
        if value.lower() == "true":
            return True
        if value.lower() == "false":
            return False
        try:
            if "." in value:
                return float(value)
            return int(value)
        except ValueError:
            return value

    def _validate_and_create(self, data: Dict[str, Any]) -> RuntimeConfig:
        # Basic validation
        if data["concurrency"]["max_workers"] <= 0:
            raise ValueError("max_workers must be > 0")
        if data["retry"]["max_attempts"] < 1:
            raise ValueError("max_attempts must be >= 1")
        
        return RuntimeConfig(
            concurrency=ConcurrencyConfig(**data["concurrency"]),
            retry=RetryConfig(**data["retry"]),
            cooldown=CooldownConfig(**data["cooldown"]),
            ai_provider=AIProvider(data["ai_provider"]),
            api_key=data["api_key"],
            telemetry=TelemetryConfig(**data["telemetry"]),
            notification=NotificationConfig(**data["notification"]),
            approval=ApprovalConfig(**data["approval"]),
            log_level=data["log_level"],
            env=data["env"],
            version=data["version"]
        )

    @property
    def config(self) -> RuntimeConfig:
        if self._config is None:
            raise RuntimeError("ConfigurationManager: config not loaded")
        return self._config