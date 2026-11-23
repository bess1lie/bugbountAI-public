from __future__ import annotations

import os
import logging
from pathlib import Path
from typing import Dict, Optional, Set
from dataclasses import dataclass

logger = logging.getLogger(__name__)

class SecretMissingError(Exception):
    """Raised when a required secret is missing from the environment."""
    pass

@dataclass
class SecretValue:
    value: str
    key: str

class SecretsManager:
    """
    A typed wrapper around environment variables for secure secret access.
    The .env file is the sole source of truth.
    """
    def __init__(self, env_file: Optional[str] = ".env"):
        self._secrets: Dict[str, str] = {}
        self._load_env(env_file)

    def _load_env(self, env_file: Optional[str]) -> None:
        """Loads secrets from the environment and optionally an .env file."""
        # 1. Load from .env if provided and exists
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
                            # Remove quotes if present
                            value = value.strip().strip('"').strip("'")
                            self._secrets[key.strip()] = value
                except Exception as e:
                    logger.error("SecretsManager: failed to read %s: %s", env_file, e)

        # 2. Override with actual environment variables (OS level takes priority)
        for key in self._secrets:
            env_val = os.getenv(key)
            if env_val:
                self._secrets[key] = env_val

    def get(self, key: str, default: Optional[str] = None) -> Optional[str]:
        """Retrieve a secret by key."""
        return self._secrets.get(key, default)

    def get_required(self, key: str) -> str:
        """Retrieve a secret or raise SecretMissingError if not found."""
        val = self.get(key)
        if val is None:
            raise SecretMissingError(f"Required secret '{key}' is missing from environment")
        return val

    def validate(self, required_keys: Set[str]) -> None:
        """
        Validates that all required keys are present.
        Used during runtime bootstrap to fail-fast.
        """
        missing = [k for k in required_keys if self.get(k) is None]
        if missing:
            logger.critical("SecretsManager: missing required secrets: %s", ", ".join(missing))
            raise SecretMissingError(f"Missing required secrets: {', '.join(missing)}")
        logger.info("SecretsManager: all required secrets validated successfully")

    def __getitem__(self, key: str) -> str:
        return self.get_required(key)
