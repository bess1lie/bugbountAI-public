from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from typing import Any, Optional, List
from framework.intelligence.context_engine import CorrelationContext, BusinessObject
from framework.intelligence.parameter_discovery import ParameterModel

logger = logging.getLogger(__name__)


@dataclass
class AttackStep:
    description: str
    evidence: str
    action: str  # "discovery", "auth_bypass", "parameter_injection", "object_access", "privilege_escalation"


@dataclass
class AttackChain:
    chain_id: str
    vulnerability_type: str
    target: str
    steps: List[AttackStep]
    confidence: float
    priority_score: float  # 0-100
    auth_required: str
    affected_objects: List[str]
    impact: str
    validation_plan: str


# Business-critical endpoint patterns
_HIGH_VALUE_PATHS = re.compile(
    r'/(admin|wallet|payment|withdraw|transfer|balance|'
    r'payout|invoice|subscription|billing|checkout|'
    r'refund|cancel|order|purchase|transaction|'
    r'password|email|phone|security|2fa|mfa|otp|'
    r'api/key|api/token|oauth|authorize|token)\b',
    re.IGNORECASE,
)
_OBJECT_PATHS = re.compile(
    r'/(order|invoice|transaction|payment|subscription|'
    r'payout|withdraw|deposit|transfer|refund|'
    r'ticket|support|message|notification|address|'
    r'shipping|item|product|listing|booking|reservation)\b',
    re.IGNORECASE,
)


class AttackChainEngine:
    def __init__(self):
        pass

    def build_chains(self, context: CorrelationContext) -> List[AttackChain]:
        chains: List[AttackChain] = []

        # 1. IDOR Pattern
        if context.auth_level.level in ("authenticated", "admin"):
            for obj in context.business_objects:
                for param in context.parameters:
                    if any(kw in param.name.lower() for kw in ("id", "uuid", "account", "user")):
                        chains.append(self._create_idor_chain(context, obj, param))

        # 2. Business Logic: wallet/payment/transfer endpoints
        if context.auth_level.level in ("authenticated", "admin"):
            if _HIGH_VALUE_PATHS.search(context.endpoint):
                chains.append(self._create_business_logic_chain(context))

        # 3. Privilege Escalation: admin operations discovered
        if context.auth_level.level == "authenticated":
            for obj in context.business_objects:
                if "admin" in obj.name.lower() or "role" in obj.name.lower():
                    chains.append(self._create_privilege_chain(context, obj))

        # 4. Mass Assignment: endpoints accepting many parameters
        if len(context.parameters) >= 3:
            chains.append(self._create_mass_assignment_chain(context))

        # 5. DOM-XSS Chain
        if context.auth_level.level == "public":
            for flow in context.js_flows:
                chains.append(self._create_dom_xss_chain(context, flow))

        # 6. Admin Exposure Chain
        if context.auth_level.level == "public" and any(
            obj.name == "Admin" for obj in context.business_objects
        ):
            chains.append(self._create_admin_exposure_chain(context))

        # 7. Account Takeover via password reset flow
        if "password" in context.endpoint.lower() or "reset" in context.endpoint.lower():
            chains.append(self._create_account_takeover_chain(context))

        return chains

    def _create_idor_chain(self, ctx: CorrelationContext, obj: BusinessObject, param: ParameterModel) -> AttackChain:
        steps = [
            AttackStep("Endpoint discovery", f"Endpoint {ctx.endpoint} found", "discovery"),
            AttackStep("Object identification", f"Associated with {obj.name} ({obj.evidence})", "object_access"),
            AttackStep("Parameter analysis", f"Identified sensitive parameter {param.name}", "parameter_injection"),
            AttackStep("Authorization check", f"Current level: {ctx.auth_level.level}", "auth_bypass"),
        ]

        confidence = (obj.confidence + param.confidence + ctx.auth_level.confidence) / 3
        score = self._calculate_priority(ctx, "IDOR", confidence, obj)

        return AttackChain(
            chain_id=f"chain_idor_{ctx.endpoint}",
            vulnerability_type="Insecure Direct Object Reference (IDOR)",
            target=ctx.endpoint,
            steps=steps,
            confidence=round(confidence, 2),
            priority_score=score,
            auth_required=ctx.auth_level.level,
            affected_objects=[obj.name],
            impact=f"Unauthorized access or modification of {obj.name} data",
            validation_plan=(
                f"1. Authenticate as User A. "
                f"2. Capture request to {ctx.endpoint} with {param.name}=A_ID. "
                f"3. Change {param.name} to B_ID and check for success."
            ),
        )

    def _create_business_logic_chain(self, ctx: CorrelationContext) -> AttackChain:
        steps = [
            AttackStep("High-value endpoint", f"Endpoint {ctx.endpoint} handles financial/privileged operations", "discovery"),
            AttackStep("Parameter enumeration", f"{len(ctx.parameters)} parameters identified", "parameter_injection"),
            AttackStep("Business logic testing", "Test for parameter tampering, negative values, or race conditions", "auth_bypass"),
        ]

        confidence = 0.6
        score = self._calculate_priority(ctx, "Business Logic", confidence, None)

        return AttackChain(
            chain_id=f"chain_biz_{ctx.endpoint}",
            vulnerability_type="Business Logic Vulnerability",
            target=ctx.endpoint,
            steps=steps,
            confidence=confidence,
            priority_score=score,
            auth_required=ctx.auth_level.level,
            affected_objects=["Financial Data / Orders"],
            impact="Financial loss, unauthorized transactions, privilege escalation",
            validation_plan=(
                f"1. Authenticate as User A. "
                f"2. Capture requests to {ctx.endpoint}. "
                f"3. Test parameter tampering, race conditions, and negative values."
            ),
        )

    def _create_privilege_chain(self, ctx: CorrelationContext, obj: BusinessObject) -> AttackChain:
        steps = [
            AttackStep("Admin/role endpoint", f"Endpoint {ctx.endpoint} controls {obj.name}", "discovery"),
            AttackStep("Auth analysis", f"Current level: {ctx.auth_level.level}", "auth_bypass"),
            AttackStep("Privilege testing", "Attempt to access admin functions from user context", "privilege_escalation"),
        ]

        confidence = 0.7
        score = self._calculate_priority(ctx, "Privilege Escalation", confidence, obj)

        return AttackChain(
            chain_id=f"chain_priv_{ctx.endpoint}",
            vulnerability_type="Privilege Escalation / Broken Access Control",
            target=ctx.endpoint,
            steps=steps,
            confidence=confidence,
            priority_score=score,
            auth_required=ctx.auth_level.level,
            affected_objects=[obj.name],
            impact="Unauthorized access to administrative functions",
            validation_plan=(
                f"1. Authenticate as regular user. "
                f"2. Attempt to access {ctx.endpoint}. "
                f"3. Verify if admin-level actions are accessible."
            ),
        )

    def _create_mass_assignment_chain(self, ctx: CorrelationContext) -> AttackChain:
        param_names = [p.name for p in ctx.parameters[:5]]
        steps = [
            AttackStep("Parameter-rich endpoint", f"{len(ctx.parameters)} parameters on {ctx.endpoint}", "discovery"),
            AttackStep("Mass assignment analysis", f"Parameters: {', '.join(param_names)}", "parameter_injection"),
            AttackStep("Role/privilege testing", "Test for role, is_admin, balance parameters", "privilege_escalation"),
        ]

        confidence = 0.5
        score = self._calculate_priority(ctx, "Mass Assignment", confidence, None)

        return AttackChain(
            chain_id=f"chain_mass_{ctx.endpoint}",
            vulnerability_type="Mass Assignment",
            target=ctx.endpoint,
            steps=steps,
            confidence=confidence,
            priority_score=score,
            auth_required=ctx.auth_level.level,
            affected_objects=param_names,
            impact="Unauthorized modification of protected fields (role, balance, status)",
            validation_plan=(
                f"1. Capture request to {ctx.endpoint}. "
                f"2. Add extra parameters like 'role=admin', 'is_admin=true', 'balance=99999'. "
                f"3. Check if the server accepts them."
            ),
        )

    def _create_dom_xss_chain(self, ctx: CorrelationContext, flow: Any) -> AttackChain:
        steps = [
            AttackStep("Source identification", f"User input from {flow.source}", "discovery"),
            AttackStep("Sink identification", f"Data flows into {flow.sink}", "parameter_injection"),
            AttackStep("Execution path", f"Publicly accessible endpoint {ctx.endpoint}", "object_access"),
        ]

        confidence = 0.9
        score = self._calculate_priority(ctx, "DOM-XSS", confidence, None)

        return AttackChain(
            chain_id=f"chain_domxss_{ctx.endpoint}",
            vulnerability_type="DOM-based Cross-Site Scripting",
            target=ctx.endpoint,
            steps=steps,
            confidence=confidence,
            priority_score=score,
            auth_required="public",
            affected_objects=["Browser Session"],
            impact="Client-side script execution, session hijacking",
            validation_plan=(
                f"1. Navigate to {ctx.endpoint} with payload in {flow.source}. "
                f"2. Verify execution in sink {flow.sink}."
            ),
        )

    def _create_admin_exposure_chain(self, ctx: CorrelationContext) -> AttackChain:
        steps = [
            AttackStep("Admin endpoint discovery", f"Endpoint {ctx.endpoint} matches admin patterns", "discovery"),
            AttackStep("Auth analysis", "Endpoint appears to be public", "auth_bypass"),
        ]

        confidence = 0.8
        score = self._calculate_priority(ctx, "Admin Exposure", confidence, None)

        return AttackChain(
            chain_id=f"chain_admin_{ctx.endpoint}",
            vulnerability_type="Exposed Admin Panel",
            target=ctx.endpoint,
            steps=steps,
            confidence=confidence,
            priority_score=score,
            auth_required="public",
            affected_objects=["Administrative Interface"],
            impact="Full system compromise via admin functions",
            validation_plan=(
                f"1. Access {ctx.endpoint} without authentication. "
                f"2. Check for administrative capabilities."
            ),
        )

    def _create_account_takeover_chain(self, ctx: CorrelationContext) -> AttackChain:
        steps = [
            AttackStep("Password endpoint", f"Password/reset flow at {ctx.endpoint}", "discovery"),
            AttackStep("Token analysis", "Check for weak or predictable reset tokens", "parameter_injection"),
            AttackStep("Account takeover", "Attempt to reset another user's password", "privilege_escalation"),
        ]

        confidence = 0.65
        score = self._calculate_priority(ctx, "Account Takeover", confidence, None)

        return AttackChain(
            chain_id=f"chain_ato_{ctx.endpoint}",
            vulnerability_type="Account Takeover",
            target=ctx.endpoint,
            steps=steps,
            confidence=confidence,
            priority_score=score,
            auth_required="public",
            affected_objects=["User Account"],
            impact="Complete account compromise, data theft",
            validation_plan=(
                "1. Initiate password reset for User B. "
                "2. Capture the reset request. "
                "3. Check if the reset token is predictable or reusable."
            ),
        )

    def _calculate_priority(
        self,
        ctx: CorrelationContext,
        vuln_type: str,
        confidence: float,
        obj: Optional[BusinessObject],
    ) -> float:
        score = 50.0  # Base

        if vuln_type == "IDOR":
            if ctx.auth_level.level == "authenticated":
                score += 20
            if ctx.auth_level.level == "admin":
                score += 10
        elif vuln_type == "Privilege Escalation":
            score += 25
        elif vuln_type == "Business Logic":
            score += 20
        elif vuln_type == "Mass Assignment":
            score += 15
        elif vuln_type == "Account Takeover":
            score += 25
        else:
            if ctx.auth_level.level == "public":
                score += 20

        if obj:
            critical_objs = {"Wallet", "Payment", "Admin", "User", "Order", "Transaction"}
            if obj.name in critical_objs:
                score += 20

        # Bonus for high-value paths
        if _HIGH_VALUE_PATHS.search(ctx.endpoint):
            score += 15

        score += confidence * 10

        return min(100.0, round(score, 2))
