"""Robinhood-specific priority model.

Weights vulnerability types by real-world payout probability on HackerOne Robinhood.
Strategy: narrow, high-value — NOT mass scanning.

Priority formula (per user spec):
    Impact x Exploitability x Novelty x Confidence

Ranks:
    1. Broken Access Control (IDOR, mass assignment, privilege escalation)
    2. Business Logic (money, wallet, crypto, transfer, limits)
    3. Authentication (OAuth, JWT, session, account linking)
    4. GraphQL (introspection, batching, deep nesting, mutations)
    5. File Upload (MIME bypass, extension bypass, SVG/PDF/ZIP)
    6. API (hidden endpoints, param pollution, prototype pollution, mass assignment)
    7. SSRF (webhook, image fetch, PDF generation)
    8. Cache (deception, poisoning)
    9. CORS (only with real impact)
    10. Race Conditions (payments, wallet, crypto, coupons, transfers)
"""

from __future__ import annotations

from framework.decision_engine.models import CandidateAnnotation
from framework.decision_engine.priority import (
    PriorityWeights,
    VALUE_SCORE,
    SCOPE_CONFIDENCE_SCORE,
    NOVELTY_SCORE,
)


VULN_TYPE_WEIGHT: dict[str, float] = {
    # Tier 1: Broken Access Control — highest payout probability
    "Insecure Direct Object Reference (IDOR)": 1.0,
    "IDOR": 1.0,
    "Broken Access Control": 0.95,
    "Mass Assignment": 0.95,
    "Privilege Escalation": 0.95,
    "Authorization Bypass": 0.95,
    "Hidden Endpoint": 0.85,
    "Internal API Exposure": 0.85,
    "Object Confusion": 0.90,

    # Tier 2: Business Logic — critical for financial platforms
    "Business Logic": 0.90,
    "Payment Manipulation": 0.95,
    "Withdrawal Bypass": 0.95,
    "Transfer Manipulation": 0.95,
    "Wallet Abuse": 0.90,
    "Crypto Transfer Bypass": 0.95,
    "Deposit Exploit": 0.90,
    "Rewards Abuse": 0.85,
    "Coupon Abuse": 0.80,
    "Limit Bypass": 0.85,
    "Race Condition": 0.90,

    # Tier 3: Authentication — session/identity attacks
    "OAuth Misconfiguration": 0.85,
    "JWT Algorithm Confusion": 0.80,
    "JWT": 0.80,
    "Refresh Token Theft": 0.80,
    "Session Fixation": 0.70,
    "Session Confusion": 0.75,
    "Account Linking Flaw": 0.80,
    "Email Verification Bypass": 0.65,
    "Authentication Bypass": 0.90,

    # Tier 4: GraphQL — specific high-value attack surface
    "GraphQL Introspection Exposed": 0.60,
    "GraphQL Authorization Bypass": 0.85,
    "GraphQL Batching Attack": 0.75,
    "GraphQL Deep Nesting": 0.70,
    "GraphQL IDOR (Query)": 0.90,
    "Dangerous GraphQL Mutation": 0.85,
    "GraphQL Risk Finding": 0.80,
    "GraphQL": 0.75,

    # Tier 5: File Upload
    "File Upload": 0.70,
    "File Upload MIME Bypass": 0.75,
    "File Upload Extension Bypass": 0.75,
    "SVG XSS via File Upload": 0.70,
    "PDF Injection": 0.60,
    "Image Upload Exploit": 0.65,

    # Tier 6: API attacks
    "API": 0.65,
    "Undocumented Endpoint": 0.70,
    "Hidden Parameter": 0.65,
    "HTTP Method Confusion": 0.55,
    "JSON Pollution": 0.60,
    "Prototype Pollution": 0.70,
    "Parameter Pollution": 0.60,

    # Tier 7: SSRF
    "SSRF (Cloud Metadata)": 0.75,
    "SSRF (Internal Network)": 0.75,
    "SSRF (DNS Rebinding)": 0.60,
    "Out-of-Band SSRF": 0.65,
    "SSRF": 0.70,
    "Server-Side Request Forgery": 0.70,

    # Tier 8: Injection (still valuable if proven)
    "SQL Injection": 0.75,
    "SQL Injection (Blind)": 0.60,
    "SQL Injection (Blind Time-based)": 0.55,
    "Cross-Site Scripting (Reflected)": 0.50,
    "Stored XSS": 0.70,
    "DOM-based Cross-Site Scripting": 0.55,
    "Server-Side Template Injection": 0.65,
    "Command Injection (Time-based)": 0.55,
    "Command Injection (Output-based)": 0.70,
    "Command Injection (Environment Leak)": 0.60,
    "Local File Inclusion (Path Traversal)": 0.60,
    "Local File Inclusion (Double Encoding)": 0.55,
    "Local File Inclusion (Wrapper)": 0.65,
    "Local File Inclusion (Configuration Disclosure)": 0.70,
    "Local File Inclusion (Source Disclosure)": 0.70,

    # Tier 9: Cache
    "Cache Deception": 0.55,
    "Cache Poisoning": 0.60,

    # Tier 10: CORS — only with real impact
    "CORS Misconfiguration": 0.35,

    # Open Redirect — only with token leakage
    "Open Redirect": 0.40,

    # Out-of-Band
    "Out-of-Band XSS": 0.50,
    "Out-of-Band (Time-correlated)": 0.45,

    # Low value — agent detects but deprioritizes
    "Debug Endpoint Exposed": 0.30,
    "Directory Listing Enabled": 0.20,
    "Information Disclosure": 0.25,

    # Explicitly excluded from reporting — zero priority
    "Missing Security Headers": 0.0,
    "SPF Record Missing or Misconfigured": 0.0,
    "DKIM Signature Missing or Weak": 0.0,
    "DMARC Policy Missing or P=None": 0.0,
    "Clickjacking": 0.0,
    "Insecure Cookie": 0.0,
    "SSL/TLS Misconfiguration": 0.0,
    "DNSSEC Missing": 0.0,
    "Subdomain Takeover": 0.0,
    "Public Information": 0.0,
    "Version Disclosure": 0.0,
    "Rate Limiting Missing": 0.0,
    "Username Enumeration": 0.0,
    "Logout CSRF": 0.0,
    "Self-XSS": 0.0,
}


EXCLUDED_FROM_REPORTING: set[str] = {
    "Missing Security Headers",
    "SPF Record Missing or Misconfigured",
    "DKIM Signature Missing or Weak",
    "DMARC Policy Missing or P=None",
    "Clickjacking",
    "Insecure Cookie",
    "SSL/TLS Misconfiguration",
    "DNSSEC Missing",
    "Subdomain Takeover",
    "Public Information",
    "Version Disclosure",
    "Rate Limiting Missing",
    "Username Enumeration",
    "Logout CSRF",
    "Self-XSS",
}


def get_vuln_type_weight(vulnerability_type: str) -> float:
    """Get the Robinhood-specific weight for a vulnerability type."""
    if not vulnerability_type:
        return 1.0
    if vulnerability_type in VULN_TYPE_WEIGHT:
        return VULN_TYPE_WEIGHT[vulnerability_type]
    # Fuzzy match: check prefixes and substrings
    vt_lower = vulnerability_type.lower()
    for key, weight in VULN_TYPE_WEIGHT.items():
        if key.lower() in vt_lower or vt_lower in key.lower():
            return weight
    return 0.5  # Unknown types get moderate weight


def is_excluded_from_reporting(vulnerability_type: str) -> bool:
    """Check if this vulnerability type should be excluded from reports."""
    if not vulnerability_type:
        return False
    if vulnerability_type in EXCLUDED_FROM_REPORTING:
        return True
    vt_lower = vulnerability_type.lower()
    for excluded in EXCLUDED_FROM_REPORTING:
        if excluded.lower() in vt_lower:
            return True
    return False


class RobinhoodPriorityModel:
    """Priority model tuned for Robinhood HackerOne program."""

    def __init__(self, weights: PriorityWeights | None = None) -> None:
        from framework.decision_engine.priority import THETA
        self.weights = weights or PriorityWeights.default()
        self.theta = THETA

    def passes_theta(self, score: float) -> bool:
        return score >= self.theta

    def set_theta(self, threshold: float) -> None:
        self.theta = threshold

    def compute(
        self,
        annot: CandidateAnnotation,
        vulnerability_type: str = "",
    ) -> float:
        """Compute priority score with vuln-type weighting.

        Formula:
            score = (EV * w_ev + Conf * w_conf + Novelty * w_novel)
                    * vuln_type_weight
                    - (cost_factor * w_cost + risk_factor * w_risk)
        """
        ev_score = VALUE_SCORE.get(annot.expected_value, 0.0)
        conf_score = VALUE_SCORE.get(annot.confidence, 0.0)
        scope_score = SCOPE_CONFIDENCE_SCORE.get(annot.scope_confidence, 0.0)
        novelty_score = NOVELTY_SCORE.get(annot.novelty, 0.0)

        cost_factor = VALUE_SCORE.get(annot.cost, 0.5)
        risk_factor = VALUE_SCORE.get(annot.risk, 0.0)

        w = self.weights

        score = (
            ev_score * w.expected_value
            + conf_score * w.confidence * scope_score
            + novelty_score * w.novelty
        )

        vuln_mult = get_vuln_type_weight(vulnerability_type)
        score *= vuln_mult

        score -= cost_factor * w.cost_discount
        score -= risk_factor * w.risk_discount

        return max(score, 0.0)
