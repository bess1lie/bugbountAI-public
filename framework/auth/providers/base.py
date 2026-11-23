from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from framework.auth.models import SessionProfile


class BaseSessionProvider(ABC):
    def __init__(self, browser_profile: str | Path | None = None):
        self._browser_profile: Path | None = Path(browser_profile) if browser_profile else None

    @abstractmethod
    def extract(self, domain: str, profile_id: str = "default") -> SessionProfile:
        ...
