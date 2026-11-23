from __future__ import annotations

from pathlib import Path
from typing import List, Optional

import yaml # type: ignore


class Scope:
    def __init__(self, allowlist: Optional[List[str]] = None, denylist: Optional[List[str]] = None):
        self._allow_raw = [d.strip().lower() for d in (allowlist or [])]
        self._deny_raw = [d.strip().lower() for d in (denylist or [])]
        self._allow = [(d, d.startswith("*.")) for d in self._allow_raw]
        self._deny = [(d, d.startswith("*.")) for d in self._deny_raw]

    @property
    def allowlist(self) -> List[str]:
        return list(self._allow_raw)

    @property
    def targets(self) -> List[str]:
        return [self._bare(d) for d in self._allow_raw if self._bare(d)]

    @staticmethod
    def _bare(pattern: str) -> str:
        return pattern[2:] if pattern.startswith("*.") else pattern

    def _matches_any(self, domain: str, patterns: list[tuple[str, bool]]) -> bool:
        domain = domain.strip().lower()
        for pat, wild in patterns:
            bare = self._bare(pat)
            if wild:
                if domain.endswith(f".{bare}"):
                    return True
            else:
                if domain == bare or domain.endswith(f".{bare}"):
                    return True
        return False

    def is_in_scope(self, domain: str) -> bool:
        if not self._allow:
            return False
        if self._matches_any(domain, self._deny):
            return False
        return self._matches_any(domain, self._allow)

    def can_scan(self, target: str) -> bool:
        target = target.strip().lower()
        if not self._allow:
            return False
        if self._matches_any(target, self._deny):
            return False
        if self._matches_any(target, self._allow):
            return True
        for pat, wild in self._allow:
            bare = self._bare(pat)
            if wild and target == bare:
                return True
        return False

    @classmethod
    def from_file(cls, path: Path) -> Scope:
        if not path.exists():
            raise FileNotFoundError(f"Scope file not found: {path}")
        with open(path) as f:
            data = yaml.safe_load(f)
        if not data:
            raise ValueError("Empty scope file")
        return cls(
            allowlist=data.get("allow", []),
            denylist=data.get("deny", []),
        )

    @classmethod
    def create_template(cls, path: Path) -> None:
        template = {
            "allow": [
                "*.example.com",
                "api.example.org",
            ],
            "deny": [
                "admin.example.com",
            ],
        }
        with open(path, "w") as f:
            yaml.dump(template, f, default_flow_style=False)
