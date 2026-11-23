from __future__ import annotations

import logging
import shutil
import sqlite3
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from framework.auth.models import SessionProfile
from framework.auth.providers.base import BaseSessionProvider
from framework.core.audit_utils import log_creation

logger = logging.getLogger(__name__)

CHROMIUM_PATHS = [
    Path.home() / ".config" / "chromium" / "Default",
    Path.home() / ".config" / "google-chrome" / "Default",
    Path.home() / ".config" / "google-chrome-stable" / "Default",
    Path.home() / ".config" / "BraveSoftware" / "Brave-Browser" / "Default",
    Path.home() / ".config" / "microsoft-edge" / "Default",
    Path.home() / "snap" / "chromium" / "common" / "chromium" / "Default",
]


class ChromiumSessionProvider(BaseSessionProvider):
    def __init__(self, browser_profile: str | Path | None = None):
        super().__init__(browser_profile)

    def _find_profile_dir(self) -> Path | None:
        if self._browser_profile and self._browser_profile.exists():
            return self._browser_profile
        for path in CHROMIUM_PATHS:
            if path.exists() and (path / "Cookies").exists():
                return path
        return None

    def extract(self, domain: str, profile_id: str = "default") -> SessionProfile:
        profile_dir = self._find_profile_dir()
        if profile_dir is None:
            raise FileNotFoundError(
                "No Chromium profile found. Looked in: " +
                ", ".join(str(p) for p in CHROMIUM_PATHS)
            )

        cookies = self._read_cookies(profile_dir, domain)

        profile = SessionProfile(
            profile_id=profile_id,
            domain=domain,
            cookies=cookies,
            role="user",
            metadata={"source": f"chromium:{profile_dir.name}", "profile_path": str(profile_dir)},
        )
        log_creation("SessionProfile", profile_id, "ChromiumSessionProvider")

        logger.info(
            "ChromiumSessionProvider: extracted %d cookies for %s from %s",
            len(cookies), domain, profile_dir,
        )
        return profile

    def _read_cookies(self, profile_dir: Path, domain: str) -> dict[str, str]:
        cookies: dict[str, str] = {}
        cookies_db = profile_dir / "Cookies"
        if not cookies_db.exists():
            return cookies

        tmp = Path(tempfile.gettempdir()) / f"cookies_copy_{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}.db"
        try:
            shutil.copy2(cookies_db, tmp)
        except (OSError, PermissionError) as e:
            logger.warning("Failed to copy Cookies DB: %s", e)
            return cookies

        try:
            conn = sqlite3.connect(str(tmp))
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute(
                "SELECT name, value, host_key, path, expires_utc, is_secure, is_httponly "
                "FROM cookies WHERE host_key LIKE ?",
                (f"%{domain}%",),
            )
            for row in cursor.fetchall():
                name = row["name"]
                value = row["value"]
                if name and value:
                    cookies[name] = value
            conn.close()
        except sqlite3.Error as e:
            logger.warning("SQLite error reading cookies: %s", e)
        finally:
            try:
                tmp.unlink()
            except OSError:
                pass

        return cookies

    def _read_local_storage(self, profile_dir: Path, domain: str) -> dict[str, Any]:
        storage: dict[str, Any] = {}
        leveldb_dir = profile_dir / "Local Storage" / "leveldb"
        if not leveldb_dir.exists():
            return storage
        try:
            import plyvel
            db = plyvel.DB(str(leveldb_dir), create_if_missing=False)
            for key_bytes, value_bytes in db:
                if key_bytes.startswith(b"_" + domain.encode()):
                    try:
                        key = key_bytes.decode("utf-8", errors="replace").split("\x00")[-1]
                        value = value_bytes.decode("utf-8", errors="replace")
                        storage[key] = value
                    except Exception:
                        pass
            db.close()
        except ImportError:
            logger.debug("plyvel not installed — skipping LocalStorage extraction")
        except Exception as e:
            logger.debug("LocalStorage extraction failed: %s", e)
        return storage
