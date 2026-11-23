from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


@dataclass
class ScopeValidation:
    is_valid: bool = False
    in_scope: bool = False
    out_of_scope: bool = False
    scope_lost: bool = False
    technique_forbidden: bool = False
    expired: bool = False
    not_yet_valid: bool = False
    path_scope_claimed: bool = False
    port_forbidden: bool = False
    method_forbidden: bool = False
    active_scan_denied: bool = False
    errors: list[str] = field(default_factory=list)


# Path-level scoping is deliberately unsupported.  If any of these appear in a
# scope file we fail closed instead of pretending a path restriction is
# enforceable (adapters and subprocess tools only reason about hostnames).
_PATH_SCOPE_KEYS = (
    "path_scope",
    "in_scope_paths",
    "allowed_paths",
    "url_prefixes",
    "scope_paths",
    "paths",
)


class ScopeValidator:
    def __init__(self, scope_path: str | Path = "governance/scope.json"):
        self.scope_path = Path(scope_path)

    @classmethod
    def _path_scope_claims(cls, data: dict[str, Any]) -> list[str]:
        claims: list[str] = []
        for key in _PATH_SCOPE_KEYS:
            if data.get(key):
                claims.append(key)
        for key in ("in_scope", "out_of_scope"):
            for pattern in data.get(key, []) or []:
                if "/" in str(pattern):
                    claims.append(f"{key} pattern {pattern!r}")
        if str(data.get("scope_granularity", "hostname")).lower() != "hostname":
            claims.append("scope_granularity")
        for key in ("path_level_scope", "active_scan"):
            block = data.get(key) or {}
            if not isinstance(block, dict):
                continue
            if block.get("path_level_scope_supported") or (
                key == "path_level_scope" and block.get("supported")
            ):
                claims.append(f"{key} claims path-level support")
        # Unknown keys that look like path/URL scoping are refused as well:
        # the adapter layer only understands hostnames, so any such claim is
        # unenforceable regardless of the spelling used in the scope file.
        for key, value in data.items():
            if key in ("path_level_scope", "scope_granularity") or not value:
                continue
            lowered = str(key).lower()
            if "path" in lowered or "url_prefix" in lowered or "url_pattern" in lowered:
                claims.append(f"unsupported scoping key {key!r}")
        return claims

    @staticmethod
    def _bare(pattern: str) -> str:
        return pattern[2:] if pattern.startswith("*.") else pattern

    @staticmethod
    def _matches_any(domain: str, patterns: list[str]) -> bool:
        domain = domain.strip().lower()
        for pat in patterns:
            pat = pat.lower()
            bare = pat[2:] if pat.startswith("*.") else pat
            if pat.startswith("*."):
                if domain.endswith(f".{bare}"):
                    return True
            else:
                if domain == bare or domain.endswith(f".{bare}"):
                    return True
        return False

    def _load(self) -> dict[str, Any]:
        if not self.scope_path.exists():
            raise FileNotFoundError(f"Scope file not found: {self.scope_path}")
        return json.loads(self.scope_path.read_text())

    def validate_target(self, target: str) -> ScopeValidation:
        sv = ScopeValidation()
        try:
            data = self._load()
        except (FileNotFoundError, json.JSONDecodeError) as e:
            sv.errors.append(str(e))
            return sv

        claims = self._path_scope_claims(data)
        if claims:
            sv.path_scope_claimed = True
            sv.errors.append(
                "Path-level scope is not supported; refusing to enforce "
                f"unsupported restriction(s): {', '.join(claims)}"
            )

        validity = data.get("validity", {})
        status = validity.get("status")
        starts = validity.get("starts")
        ends = validity.get("ends")

        if status == "SCOPE_LOST":
            sv.scope_lost = True
            sv.errors.append("Scope status is SCOPE_LOST")

        if starts:
            try:
                start_dt = datetime.fromisoformat(starts)
                if datetime.now(timezone.utc) < start_dt.replace(tzinfo=timezone.utc):
                    sv.not_yet_valid = True
                    sv.errors.append(f"Scope not valid until {starts}")
            except (ValueError, TypeError):
                pass

        if ends:
            try:
                end_dt = datetime.fromisoformat(ends)
                if datetime.now(timezone.utc) > end_dt.replace(tzinfo=timezone.utc):
                    sv.expired = True
                    sv.errors.append(f"Scope expired at {ends}")
            except (ValueError, TypeError):
                pass

        in_scope_list = [s.lower() for s in data.get("in_scope", [])]
        out_of_scope_list = [s.lower() for s in data.get("out_of_scope", [])]
        target_lower = target.lower().strip()

        matched_in = self._matches_any(target_lower, in_scope_list)
        matched_out = self._matches_any(target_lower, out_of_scope_list)

        if matched_out:
            # Deny always wins: a broad in_scope wildcard must never re-enable
            # a host that the program explicitly excluded.
            sv.out_of_scope = True
            sv.in_scope = False
            sv.errors.append(f"Target {target} is out of scope")
        elif matched_in:
            sv.in_scope = True
        else:
            sv.out_of_scope = True
            sv.errors.append(f"Target {target} not found in scope")

        sv.is_valid = not (
            sv.scope_lost
            or sv.out_of_scope
            or sv.expired
            or sv.not_yet_valid
            or sv.technique_forbidden
            or sv.path_scope_claimed
        )
        return sv

    def validate_target_for_scanning(self, target: str) -> ScopeValidation:
        sv = self.validate_target(target)
        if sv.in_scope:
            return sv

        if sv.out_of_scope:
            sv.errors.append(f"Target {target} not in-scope — scanning prohibited")
            sv.is_valid = False

        return sv

    def validate_target_for_reporting(self, target: str) -> ScopeValidation:
        sv = self.validate_target(target)
        if sv.in_scope:
            return sv

        if sv.out_of_scope:
            sv.errors.append(f"Target {target} not in-scope — reporting prohibited")
            sv.is_valid = False

        return sv

    def validate_connection(
        self,
        target: str,
        port: int | None = None,
        method: str | None = None,
    ) -> ScopeValidation:
        """Validate host + port + method for an individual connection.

        ``allowed_ports``/``allowed_methods`` are optional in legacy scope
        files; when absent, 80/443 and all methods stay allowed.  A scope file
        that declares path-level restrictions fails closed via
        :meth:`validate_target`.
        """
        sv = self.validate_target(target)
        if not sv.is_valid:
            return sv
        try:
            data = self._load()
        except (FileNotFoundError, json.JSONDecodeError) as e:
            sv.errors.append(str(e))
            sv.is_valid = False
            return sv

        allowed_ports = data.get("allowed_ports")
        if port is not None and allowed_ports is not None:
            ports = {int(p) for p in allowed_ports if str(p).isdigit()}
            if int(port) not in ports:
                sv.port_forbidden = True
                sv.is_valid = False
                sv.errors.append(f"Port {port} is not allowed by scope ({sorted(ports)})")

        allowed_methods = data.get("allowed_methods")
        if method and allowed_methods:
            methods = {str(m).upper() for m in allowed_methods}
            if method.upper() not in methods:
                sv.method_forbidden = True
                sv.is_valid = False
                sv.errors.append(f"HTTP method {method.upper()} is not allowed by scope")

        return sv

    def validate_active_scan(
        self,
        target: str,
        *,
        explicit_scope: bool = False,
        confirmed: bool = False,
        path_scope: str | None = None,
    ) -> ScopeValidation:
        """Active scanning needs an explicit scope *and* human confirmation.

        Public scope files set ``active_scan.allowed = false``; such a file
        cannot be enabled by callers passing flags alone.  Any attempt to add
        path-level scope also fails closed here.
        """
        sv = self.validate_connection(target)
        try:
            data = self._load()
        except (FileNotFoundError, json.JSONDecodeError) as e:
            sv.errors.append(str(e))
            sv.is_valid = False
            return sv

        active = data.get("active_scan") or {}
        if not isinstance(active, dict):
            active = {}

        if path_scope:
            sv.path_scope_claimed = True
            sv.active_scan_denied = True
            sv.errors.append("Path-level scope is not supported in active mode")
        if not active.get("allowed", False):
            sv.active_scan_denied = True
            sv.errors.append("Active scanning is not allowed by this scope")
        if active.get("requires_explicit_scope", True) and not explicit_scope:
            sv.active_scan_denied = True
            sv.errors.append("Active scanning requires an explicit scope declaration")
        confirmation_required = active.get("requires_human_confirmation", True) or (
            "active_scan" in (data.get("human_confirmation_required_for") or [])
        )
        if confirmation_required and not confirmed:
            sv.active_scan_denied = True
            sv.errors.append("Active scanning requires human confirmation")

        if sv.active_scan_denied:
            sv.is_valid = False
        return sv

    def validate_technique(self, technique: str) -> ScopeValidation:
        sv = ScopeValidation()
        try:
            data = self._load()
        except (FileNotFoundError, json.JSONDecodeError) as e:
            sv.errors.append(str(e))
            return sv

        forbidden = [t.lower() for t in data.get("forbidden_techniques", [])]
        if technique.lower() in forbidden:
            sv.technique_forbidden = True
            sv.errors.append(f"Technique \'{technique}\' is forbidden by scope")
        return sv

    def validate_technique_for_reporting(self, technique: str) -> ScopeValidation:
        sv = self.validate_technique(technique)
        if sv.technique_forbidden:
            sv.is_valid = False

        return sv
