from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)

IGNORE_KEYS = {
    "timestamp", "date", "datetime", "created_at", "updated_at", "modified_at",
    "request_id", "req_id", "requestId",
    "trace_id", "traceId", "trace",
    "nonce", "csrf", "csrf_token", "csrfToken", "csrfmiddlewaretoken",
    "etag", "ETag",
    "x_request_id", "x_request-id", "x-trace-id",
    "correlation_id", "correlationId",
    "server_time", "serverTime",
    "cache_key", "cacheKey",
    "session_id", "sessionid", "sessionId", "sid",
    "access_token", "refresh_token", "token", "accessToken", "refreshToken",
    "jti", "iat", "exp", "nbf",
    "authorization",
    "signature", "hash", "checksum", "digest",
    "ip", "ip_address", "remote_addr", "x-forwarded-for",
    "last_login", "last_access", "last_activity",
    "rate_limit", "rateLimit", "retry-after",
    "captcha", "recaptcha",
}


UUID_PATTERN = re.compile(
    r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}',
    re.IGNORECASE,
)
JWT_PATTERN = re.compile(r'^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$')
TIMESTAMP_PATTERN = re.compile(r'^\d{13}$|^\d{10}$')
DATE_PATTERN = re.compile(r'^\d{4}-\d{2}-\d{2}')


@dataclass
class DiffResult:
    changed_fields: list[str] = field(default_factory=list)
    new_fields: list[str] = field(default_factory=list)
    removed_fields: list[str] = field(default_factory=list)
    type_changes: list[str] = field(default_factory=list)
    value_changes: list[dict[str, Any]] = field(default_factory=list)
    confidence: float = 0.0
    verdict: str = "NO_DIFF"

    def to_dict(self) -> dict[str, Any]:
        return {
            "changed_fields": self.changed_fields,
            "new_fields": self.new_fields,
            "removed_fields": self.removed_fields,
            "type_changes": self.type_changes,
            "value_changes": self.value_changes,
            "confidence": self.confidence,
            "verdict": self.verdict,
        }


class DiffEngine:
    @staticmethod
    def compare(
        response_a: str,
        response_b: str,
        status_a: int = 200,
        status_b: int = 200,
    ) -> DiffResult:
        result = DiffResult()
        if status_a == 401 or status_b == 401 or status_a == 403 or status_b == 403:
            result.verdict = "AUTH_REQUIRED"
            return result
        if status_a != status_b and abs(status_a - status_b) > 10:
            result.verdict = "STATUS_DIFF"
            result.confidence = 0.3
            return result

        data_a = DiffEngine._parse_json(response_a)
        data_b = DiffEngine._parse_json(response_b)
        if data_a is None or data_b is None:
            result.verdict = "NON_JSON"
            return result

        DiffEngine._compare_dicts(data_a, data_b, "", result)

        total = len(DiffEngine._flatten_keys(data_a))
        meaningful = len(result.changed_fields) + len(result.new_fields)
        if total > 0:
            result.confidence = min(1.0, meaningful / max(total, 1))
        if result.changed_fields or result.new_fields:
            result.verdict = "IDOR_LIKELY" if result.confidence > 0.3 else "MINOR_DIFF"
        return result

    @staticmethod
    def _parse_json(text: str) -> Any:
        if not text:
            return None
        text = text.strip()
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            pass
        try:
            text = text[text.index("{"):text.rindex("}") + 1]
            return json.loads(text)
        except (ValueError, json.JSONDecodeError):
            return None

    @staticmethod
    def _should_ignore(key: str, value: Any) -> bool:
        lower = key.lower().replace("-", "_")
        if lower in IGNORE_KEYS:
            return True
        if any(pat in lower for pat in ("timestamp", "nonce", "trace", "etag", "request_id", "session", "token", "access_token", "signature", "hash")):
            return True
        if isinstance(value, str):
            if UUID_PATTERN.match(value):
                return True
            if JWT_PATTERN.match(value):
                return True
            if TIMESTAMP_PATTERN.match(value):
                return True
        return False

    @staticmethod
    def _compare_dicts(
        a: Any, b: Any, prefix: str, result: DiffResult,
    ) -> None:
        if type(a) is not type(b):
            result.type_changes.append(f"{prefix}: {type(a).__name__}→{type(b).__name__}")
            return
        if isinstance(a, dict):
            keys_a = set(a.keys())
            keys_b = set(b.keys())
            for k in keys_a - keys_b:
                if not DiffEngine._should_ignore(k, a.get(k)):
                    result.removed_fields.append(f"{prefix}.{k}" if prefix else k)
            for k in keys_b - keys_a:
                if not DiffEngine._should_ignore(k, b.get(k)):
                    result.new_fields.append(f"{prefix}.{k}" if prefix else k)
            for k in keys_a & keys_b:
                if DiffEngine._should_ignore(k, a[k]):
                    continue
                full_key = f"{prefix}.{k}" if prefix else k
                if isinstance(a[k], dict) and isinstance(b[k], dict):
                    DiffEngine._compare_dicts(a[k], b[k], full_key, result)
                elif isinstance(a[k], list) and isinstance(b[k], list):
                    if len(a[k]) != len(b[k]):
                        result.changed_fields.append(f"{full_key}[len: {len(a[k])}→{len(b[k])}]")
                    else:
                        for i in range(min(len(a[k]), len(b[k]))):
                            DiffEngine._compare_dicts(
                                a[k][i] if isinstance(a[k][i], dict) else a[k][i],
                                b[k][i] if isinstance(b[k][i], dict) else b[k][i],
                                f"{full_key}[{i}]", result,
                            )
                elif str(a[k]) != str(b[k]):
                    result.changed_fields.append(full_key)
                    result.value_changes.append({
                        "field": full_key,
                        "from": str(a[k])[:200],
                        "to": str(b[k])[:200],
                    })
        elif isinstance(a, list):
            if len(a) != len(b):
                result.changed_fields.append(f"{prefix}[len: {len(a)}→{len(b)}]")

    @staticmethod
    def _flatten_keys(obj: Any, prefix: str = "") -> list[str]:
        keys: list[str] = []
        if isinstance(obj, dict):
            for k, v in obj.items():
                full = f"{prefix}.{k}" if prefix else k
                keys.append(full)
                if isinstance(v, dict):
                    keys.extend(DiffEngine._flatten_keys(v, full))
        elif isinstance(obj, list):
            for i, item in enumerate(obj):
                keys.extend(DiffEngine._flatten_keys(item, f"{prefix}[{i}]"))
        return keys
