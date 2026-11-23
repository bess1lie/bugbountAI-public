from __future__ import annotations

import logging
from typing import Any
from urllib.parse import urlparse

from framework.auth.vault import SessionVault

logger = logging.getLogger(__name__)


class SessionInjector:
    def __init__(self, vault: SessionVault | None = None):
        self._vault = vault

    @property
    def vault(self) -> SessionVault | None:
        return self._vault

    @vault.setter
    def vault(self, v: SessionVault) -> None:
        self._vault = v

    def inject_into_kwargs(self, target: str, kwargs: dict[str, Any]) -> dict[str, Any]:
        if not self._vault:
            return kwargs
        domain = self._extract_domain(target)
        if not domain:
            return kwargs
        auth_headers = self._vault.get_auth_headers(domain)
        if not auth_headers:
            return kwargs
        existing = kwargs.get("headers", {}) if isinstance(kwargs.get("headers"), dict) else {}
        merged = {**existing, **auth_headers}
        result = dict(kwargs)
        result["headers"] = merged
        return result

    @staticmethod
    def _extract_domain(target: str) -> str:
        if not target:
            return ""
        if "://" in target:
            parsed = urlparse(target)
            return (parsed.hostname or "").lower()
        if target.startswith("/") or "." not in target:
            return ""
        return target.lower()
