from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any

from framework.auth.models import SessionProfile
from framework.core.audit_utils import log_creation
from framework.governance.egress_guard import EgressBlocked
from framework.governance.request_guard import OutOfScopeError, guarded_httpx_client

logger = logging.getLogger(__name__)


class SessionVault:
    def __init__(self, state_manager: Any = None):
        self._profiles: dict[str, SessionProfile] = {}
        self._active_profile_id: str | None = None
        self._sm = state_manager
        self._fallback_order: list[str] = []

    @property
    def active_profile(self) -> SessionProfile | None:
        if self._active_profile_id:
            return self._profiles.get(self._active_profile_id)
        return None

    def add(self, profile: SessionProfile) -> None:
        self._profiles[profile.profile_id] = profile
        log_creation("SessionVaultEntry", profile.profile_id, "SessionVault")
        if self._active_profile_id is None:
            self._active_profile_id = profile.profile_id
        if profile.profile_id not in self._fallback_order:
            self._fallback_order.append(profile.profile_id)
        self._validate_jwt_expiry(profile)
        if self._sm:
            self._persist()

    def get(self, profile_id: str) -> SessionProfile | None:
        return self._profiles.get(profile_id)

    def list_profiles(self) -> list[SessionProfile]:
        return list(self._profiles.values())

    def remove(self, profile_id: str) -> bool:
        if profile_id in self._profiles:
            del self._profiles[profile_id]
            if self._active_profile_id == profile_id:
                self._active_profile_id = next(iter(self._profiles), None)
            if profile_id in self._fallback_order:
                self._fallback_order.remove(profile_id)
            return True
        return False

    def get_auth_headers(self, domain: str) -> dict[str, str]:
        profile = self.active_profile
        if profile:
            if not profile.is_valid or self._is_token_expired(profile):
                self._switch_to_next_valid()
                profile = self.active_profile
        if not profile or not profile.is_valid:
            return {}
        if profile.domain not in domain and domain not in profile.domain:
            return {}
        headers: dict[str, str] = {}
        if profile.cookies:
            cookie_str = "; ".join(f"{k}={v}" for k, v in profile.cookies.items())
            headers["Cookie"] = cookie_str
        for k, v in profile.headers.items():
            headers[k] = v
        # 1. Bearer token
        if profile.tokens.get("access_token"):
            headers["Authorization"] = f"Bearer {profile.tokens['access_token']}"
        # 2. API key
        api_keys = getattr(profile, 'api_keys', {}) or {}
        for key_name, key_value in api_keys.items():
            headers[key_name] = key_value
        # 3. CSRF token
        csrf = getattr(profile, 'csrf_token', "") or ""
        if csrf:
            headers["X-CSRFToken"] = csrf
        return headers

    def _switch_to_next_valid(self) -> None:
        for pid in self._fallback_order:
            profile = self._profiles.get(pid)
            if profile and profile.is_valid and not self._is_token_expired(profile):
                self._active_profile_id = pid
                return

    @staticmethod
    def _is_token_expired(profile: SessionProfile) -> bool:
        token = profile.tokens.get("access_token", "")
        if not token or "." not in token:
            return False
        try:
            import base64
            import json
            import time
            payload_b64 = token.split(".")[1]
            payload_b64 += "=" * (4 - len(payload_b64) % 4)
            payload = json.loads(base64.urlsafe_b64decode(payload_b64))
            exp = payload.get("exp", 0)
            if exp > 0 and time.time() > exp:
                logger.debug("SessionVault: JWT expired for profile %s", profile.profile_id)
                return True
        except Exception:
            pass
        return False

    @staticmethod
    def _validate_jwt_expiry(profile: SessionProfile) -> None:
        if SessionVault._is_token_expired(profile):
            profile.is_valid = False

    @staticmethod
    def extract_csrf_from_html(html_body: str) -> str:
        import re
        patterns = [
            r'<meta\s+name="csrf-token"\s+content="([^"]+)"',
            r'<meta\s+name="csrfmiddlewaretoken"\s+content="([^"]+)"',
            r'<input[^>]+name="csrfmiddlewaretoken"[^>]+value="([^"]+)"',
            r'<input[^>]+name="_csrf"[^>]+value="([^"]+)"',
            r'name="csrf-token"\s+content="([^"]+)"',
        ]
        for pat in patterns:
            m = re.search(pat, html_body, re.IGNORECASE)
            if m:
                return m.group(1)
        return ""

    def get_active_profile(self) -> SessionProfile | None:
        return self.active_profile

    def set_active_profile(self, profile_id: str) -> bool:
        if profile_id in self._profiles:
            self._active_profile_id = profile_id
            return True
        return False

    def validate(self, profile_id: str) -> bool:
        profile = self._profiles.get(profile_id)
        if not profile:
            return False
        try:
            url = f"https://{profile.domain}/"
            headers = {}
            if profile.cookies:
                cookie_str = "; ".join(f"{k}={v}" for k, v in profile.cookies.items())
                headers["Cookie"] = cookie_str
            # Session-validation probes must pass the same scope/egress checks
            # as every other request; an out-of-scope domain fails closed.
            with guarded_httpx_client(timeout=10) as client:
                resp = client.head(url, headers=headers)
                is_valid = resp.status_code < 400
        except (OutOfScopeError, EgressBlocked):
            logger.warning("SessionVault: validation target refused by egress guard")
            is_valid = False
        except Exception:
            is_valid = False
        profile.is_valid = is_valid
        profile.last_validated = datetime.now(timezone.utc).isoformat()
        return is_valid

    def load_persisted(self) -> None:
        if not self._sm:
            return
        try:
            data = self._sm.read("auth_vault.json")
            if not data:
                return
            for pid, pdata in data.get("profiles", {}).items():
                self._profiles[pid] = SessionProfile.from_dict(pdata)
            self._active_profile_id = data.get("active_profile_id")
            logger.info("SessionVault: loaded %d profiles", len(self._profiles))
        except Exception:
            pass

    def _persist(self) -> None:
        if not self._sm:
            return
        try:
            from framework.state_manager.models import Role
            data = {
                "profiles": {pid: p.to_dict() for pid, p in self._profiles.items()},
                "active_profile_id": self._active_profile_id,
            }
            self._sm.write("auth_vault.json", data, Role.RECOVERY,
                           reason="SessionVault persist", skip_invariants=True)
        except Exception as e:
            logger.debug("SessionVault: persist failed: %s", e)
