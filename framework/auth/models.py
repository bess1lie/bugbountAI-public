from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


@dataclass
class SessionProfile:
    profile_id: str
    domain: str
    cookies: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    tokens: dict[str, str] = field(default_factory=dict)
    api_keys: dict[str, str] = field(default_factory=dict)
    csrf_token: str = ""
    local_storage: dict[str, Any] = field(default_factory=dict)
    session_storage: dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    expires_at: str | None = None
    last_validated: str = ""
    role: str = "user"
    is_valid: bool = True
    metadata: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile_id": self.profile_id,
            "domain": self.domain,
            "cookies": dict(self.cookies),
            "headers": dict(self.headers),
            "tokens": dict(self.tokens),
            "api_keys": dict(self.api_keys),
            "csrf_token": self.csrf_token,
            "local_storage": dict(self.local_storage),
            "session_storage": dict(self.session_storage),
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "last_validated": self.last_validated,
            "role": self.role,
            "is_valid": self.is_valid,
            "metadata": dict(self.metadata),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SessionProfile:
        return cls(
            profile_id=data["profile_id"],
            domain=data.get("domain", ""),
            cookies=data.get("cookies", {}),
            headers=data.get("headers", {}),
            tokens=data.get("tokens", {}),
            api_keys=data.get("api_keys", {}),
            csrf_token=data.get("csrf_token", ""),
            local_storage=data.get("local_storage", {}),
            session_storage=data.get("session_storage", {}),
            created_at=data.get("created_at", ""),
            expires_at=data.get("expires_at"),
            last_validated=data.get("last_validated", ""),
            role=data.get("role", "user"),
            is_valid=data.get("is_valid", True),
            metadata=data.get("metadata", {}),
        )
