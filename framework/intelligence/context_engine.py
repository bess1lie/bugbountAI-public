from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Any, Set, Optional
from framework.intelligence.http_analyzer import HTTPFinding
from framework.intelligence.parameter_discovery import ParameterModel

logger = logging.getLogger(__name__)

@dataclass
class AuthLevel:
    level: str # "public", "authenticated", "admin", "internal", "unknown"
    confidence: float
    evidence: str

@dataclass(frozen=True)
class BusinessObject:
    name: str # "User", "Wallet", "Order", etc.
    confidence: float
    evidence: str

@dataclass
class CorrelationContext:
    endpoint: str
    auth_level: AuthLevel = field(default_factory=lambda: AuthLevel("unknown", 0.0, ""))
    business_objects: Set[BusinessObject] = field(default_factory=set)
    parameters: list[ParameterModel] = field(default_factory=list)
    js_flows: list[Any] = field(default_factory=list)
    http_findings: list[HTTPFinding] = field(default_factory=list)

class ContextEngine:
    def __init__(self):
        self.context_map: dict[str, CorrelationContext] = {}
        
        # Business object keywords
        self.biz_obj_patterns = {
            "User": r"(?i)(user|profile|account|member|customer)",
            "Wallet": r"(?i)(wallet|balance|fund|credit|payment_method)",
            "Order": r"(?i)(order|purchase|transaction|checkout|cart)",
            "Payment": r"(?i)(payment|pay|stripe|paypal|invoice)",
            "Refund": r"(?i)(refund|return|reversal)",
            "Coupon": r"(?i)(coupon|promo|discount|voucher)",
            "Admin": r"(?i)(admin|superuser|privileged|management|root)",
            "Merchant": r"(?i)(merchant|vendor|seller|store)",
            "Product": r"(?i)(product|item|sku|catalog)",
            "Address": r"(?i)(address|location|shipping|billing)",
        }

    def get_context(self, endpoint: str) -> CorrelationContext:
        if endpoint not in self.context_map:
            self.context_map[endpoint] = CorrelationContext(endpoint=endpoint)
        return self.context_map[endpoint]

    def analyze_auth(self, endpoint: str, response_data: dict[str, Any]) -> AuthLevel:
        headers = response_data.get("headers", {})
        status_code = response_data.get("status_code", 200)
        normalized_headers = {k.lower(): v for k, v in headers.items()}

        # Admin heuristic
        if "admin" in endpoint.lower() or "management" in endpoint.lower():
            return AuthLevel("admin", 0.7, "Endpoint name suggests admin access")

        # Redirect to login
        location = normalized_headers.get("location", "")
        if status_code in (301, 302) and ("login" in location.lower() or "auth" in location.lower()):
            return AuthLevel("authenticated", 0.9, "Redirects to login page")

        # 401/403 status
        if status_code == 401:
            return AuthLevel("authenticated", 0.9, "Returns 401 Unauthorized")
        if status_code == 403:
            return AuthLevel("admin", 0.6, "Returns 403 Forbidden (possibly admin only)")

        # Check for session cookies/JWT in response (sets auth)
        set_cookie = normalized_headers.get("set-cookie", "")
        if "session" in set_cookie.lower() or "jwt" in set_cookie.lower():
            return AuthLevel("authenticated", 0.5, "Sets authentication cookies")

        return AuthLevel("public", 0.4, "No obvious auth requirement")

    def extract_business_objects(self, endpoint: str, response_data: dict[str, Any]) -> Set[BusinessObject]:
        objects = set()
        body = response_data.get("body", "")
        url = endpoint

        # Combine URL and body for pattern matching
        combined_text = f"{url} {body}"
        
        for obj_name, pattern in self.biz_obj_patterns.items():
            if re.search(pattern, combined_text):
                objects.add(BusinessObject(
                    name=obj_name,
                    confidence=0.7,
                    evidence=f"Pattern match in {url}"
                ))
        
        return objects

    def correlate(self, endpoint: str, response_data: dict[str, Any], parameters: Optional[list[ParameterModel]] = None):
        ctx = self.get_context(endpoint)
        ctx.auth_level = self.analyze_auth(endpoint, response_data)
        ctx.business_objects.update(self.extract_business_objects(endpoint, response_data))
        if parameters:
            ctx.parameters.extend(parameters)
