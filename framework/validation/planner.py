from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, List
from enum import Enum

logger = logging.getLogger(__name__)

class ValidationAction(str, Enum):
    HTTP_REQUEST = "http_request"
    JS_ANALYSIS = "js_analysis"
    HEADER_CHECK = "header_check"
    CORS_PROBE = "cors_probe"
    GQL_INTROSPECTION = "gql_introspection"

@dataclass
class ValidationStep:
    step_id: str
    action: ValidationAction
    params: dict[str, Any]
    expected_outcome: str
    success_criteria: str
    auth_required: str = "public"
    description: str = ""

@dataclass
class ValidationPlan:
    hypothesis_id: str
    steps: List[ValidationStep]
    priority: float
    estimated_cost: float = 1.0
    description: str = ""

class ValidationPlanner:
    def __init__(self):
        # Mapping vulnerability types to planning logic
        self._strategies = {
            "Insecure Direct Object Reference (IDOR)": self._plan_idor,
            "Cross-Site Scripting (DOM-based)": self._plan_dom_xss,
            "SSRF (DOM-based)": self._plan_dom_ssrf,
            "Open Redirect / DOM-XSS": self._plan_open_redirect,
            "Exposed Admin Panel": self._plan_admin_panel,
            "GraphQL Introspection Exposed": self._plan_gql_introspection,
        }

    def plan(self, hypothesis: Any) -> ValidationPlan:
        """
        Generates a validation plan for a given hypothesis.
        """
        vuln_type = hypothesis.vulnerability_type
        target = hypothesis.target
        
        logger.info("ValidationPlanner: planning for %s on %s", vuln_type, target)
        
        strategy = self._strategies.get(vuln_type, self._plan_generic)
        steps = strategy(hypothesis)
        
        return ValidationPlan(
            hypothesis_id=getattr(hypothesis, "id", "unknown"),
            steps=steps,
            priority=hypothesis.score if hasattr(hypothesis, "score") else 0.5,
            description=f"Validation plan for {vuln_type} on {target}"
        )

    def _plan_idor(self, h: Any) -> List[ValidationStep]:
        # IDOR needs: 1. Request with own ID, 2. Request with other ID, 3. Comparison
        # We assume parameters are already extracted by the Intelligence engine
        params = []
        for ev in h.evidence:
            if "param=" in ev.get("text", ""):
                p = ev["text"].split("param=")[1].split(" ")[0]
                params.append(p)
        
        param = params[0] if params else "id"
        
        return [
            ValidationStep(
                step_id="idor_baseline",
                action=ValidationAction.HTTP_REQUEST,
                params={"method": "GET", "url": h.target, "payload": {param: "OWN_ID"}},
                expected_outcome="200 OK with user data",
                success_criteria="Response contains sensitive data for current user",
                auth_required="authenticated",
                description="Establish baseline request with owned object"
            ),
            ValidationStep(
                step_id="idor_probe",
                action=ValidationAction.HTTP_REQUEST,
                params={"method": "GET", "url": h.target, "payload": {param: "OTHER_ID"}},
                expected_outcome="200 OK with other user data",
                success_criteria="Response contains sensitive data and differs from baseline",
                auth_required="authenticated",
                description="Probe for unauthorized access to other object"
            )
        ]

    def _plan_dom_xss(self, h: Any) -> List[ValidationStep]:
        # DOM XSS needs: 1. Check if target is reachable, 2. Analyze sink reachability
        return [
            ValidationStep(
                step_id="dom_xss_reachability",
                action=ValidationAction.HTTP_REQUEST,
                params={"method": "GET", "url": h.target},
                expected_outcome="200 OK",
                success_criteria="Page loads and contains the vulnerable JS",
                auth_required="public",
                description="Verify endpoint is reachable"
            ),
            ValidationStep(
                step_id="dom_xss_sink_verify",
                action=ValidationAction.JS_ANALYSIS,
                params={"target": h.target, "sink": "innerHTML"},
                expected_outcome="Sink reachable from source",
                success_criteria="Data flow from user-controlled source to sink confirmed",
                auth_required="public",
                description="Analyze JS to confirm source-to-sink reachability"
            )
        ]

    def _plan_dom_ssrf(self, h: Any) -> List[ValidationStep]:
        return [
            ValidationStep(
                step_id="dom_ssrf_reachability",
                action=ValidationAction.HTTP_REQUEST,
                params={"method": "GET", "url": h.target},
                expected_outcome="200 OK",
                success_criteria="Page loads",
                auth_required="public",
                description="Verify endpoint reachability"
            ),
            ValidationStep(
                step_id="dom_ssrf_sink_verify",
                action=ValidationAction.JS_ANALYSIS,
                params={"target": h.target, "sink": "fetch"},
                expected_outcome="Fetch sink reachable",
                success_criteria="User-controlled URL can be passed to fetch",
                auth_required="public",
                description="Analyze JS for SSRF sink reachability"
            )
        ]

    def _plan_open_redirect(self, h: Any) -> List[ValidationStep]:
        return [
            ValidationStep(
                step_id="redirect_probe",
                action=ValidationAction.HTTP_REQUEST,
                params={"method": "GET", "url": h.target, "payload": {"url": "http://evil.com"}},
                expected_outcome="302 Redirect to evil.com",
                success_criteria="Location header contains external domain",
                auth_required="public",
                description="Probe for open redirect to external domain"
            )
        ]

    def _plan_admin_panel(self, h: Any) -> List[ValidationStep]:
        return [
            ValidationStep(
                step_id="admin_access_check",
                action=ValidationAction.HTTP_REQUEST,
                params={"method": "GET", "url": h.target},
                expected_outcome="200 OK with admin content",
                success_criteria="Response body contains admin keywords (e.g. 'Dashboard', 'Manage')",
                auth_required="public",
                description="Check if admin panel is accessible without auth"
            )
        ]

    def _plan_gql_introspection(self, h: Any) -> List[ValidationStep]:
        return [
            ValidationStep(
                step_id="gql_introspection_probe",
                action=ValidationAction.GQL_INTROSPECTION,
                params={"url": h.target, "query": "query { __schema { types { name } } }"},
                expected_outcome="200 OK with schema",
                success_criteria="Response contains __schema data",
                auth_required="public",
                description="Probe for GraphQL introspection"
            )
        ]

    def _plan_generic(self, h: Any) -> List[ValidationStep]:
        return [
            ValidationStep(
                step_id="generic_probe",
                action=ValidationAction.HTTP_REQUEST,
                params={"method": "GET", "url": h.target},
                expected_outcome="Valid response",
                success_criteria="Response status is 200",
                auth_required="public",
                description="Generic reachability probe"
            )
        ]
