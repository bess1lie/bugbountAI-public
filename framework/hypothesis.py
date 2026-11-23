from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from framework.attack_graph import AttackGraph, AttackGraphBuilder
from framework.core.llm_client import LLMClient, MockProvider
from framework.prompts import render_prompt
from framework.intelligence.js_analyzer import analyze_all_js
from framework.intelligence.data_flow import DataFlowAnalyzer
from framework.intelligence.http_analyzer import analyze_http_response
from framework.intelligence.parameter_discovery import ParameterDiscovery, EndpointParameters
from framework.intelligence.context_engine import ContextEngine
from framework.intelligence.attack_chains import AttackChainEngine
from framework.paths import get_javascript_dir

logger = logging.getLogger(__name__)


@dataclass
class Hypothesis:
    vulnerability_type: str
    target: str
    confidence: float
    evidence: list[dict[str, str]] = field(default_factory=list)
    remediation: str = ""
    pattern_name: str = ""
    score: float = 0.0
    default_conf: float = 0.5
    confidence_source: str = "unknown"

    def to_dict(self) -> dict[str, Any]:
        return {
            "vulnerability_type": self.vulnerability_type,
            "target": self.target,
            "confidence": self.confidence,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "pattern_name": self.pattern_name,
            "score": self.score,
            "default_conf": self.default_conf,
            "confidence_source": self.confidence_source,
        }


HYPOTHESIS_PATTERNS: list[dict[str, Any]] = [
    {
        "name": "sqli_error_based",
        "description": "SQL injection detected via database error messages in response",
        "indicators": [
            {"type": "vuln_test_result", "vuln_type": "SQL Injection (Error-based)", "weight": 1.0},
            {"type": "status_code", "pattern": "500|404", "weight": 0.2},
        ],
        "vulnerability_type": "SQL Injection",
        "remediation": "Use parameterized queries or prepared statements. Never concatenate user input into SQL queries.",
        "confidence_default": 0.85,
        "severity": "critical",
        "cwe": ["CWE-89"],
        "owasp": ["OWASP-TOP10:A03"],
    },
    {
        "name": "sqli_boolean_based",
        "description": "SQL injection detected via boolean-based blind technique (response diff on true/false conditions)",
        "indicators": [
            {"type": "vuln_test_result", "vuln_type": "SQL Injection (Boolean-based)", "weight": 1.0},
        ],
        "vulnerability_type": "SQL Injection (Blind)",
        "remediation": "Use parameterized queries. Apply strict input validation.",
        "confidence_default": 0.70,
        "severity": "critical",
        "cwe": ["CWE-89"],
        "owasp": ["OWASP-TOP10:A03"],
    },
    {
        "name": "sqli_time_based",
        "description": "SQL injection detected via time-based blind technique (response delay on sleep/pg_sleep/WAITFOR)",
        "indicators": [
            {"type": "vuln_test_result", "vuln_type": "SQL Injection (Time-based)", "weight": 1.0},
        ],
        "vulnerability_type": "SQL Injection (Blind Time-based)",
        "remediation": "Use parameterized queries. Set database timeout limits.",
        "confidence_default": 0.80,
        "severity": "critical",
        "cwe": ["CWE-89"],
        "owasp": ["OWASP-TOP10:A03"],
    },
    {
        "name": "xss_reflected",
        "description": "Cross-Site Scripting detected via reflected payload in HTTP response",
        "indicators": [
            {"type": "vuln_test_result", "vuln_type": "Cross-Site Scripting (Reflected)", "weight": 1.0},
        ],
        "vulnerability_type": "Cross-Site Scripting (Reflected)",
        "remediation": "Encode output based on context (HTML entity, JS unicode, URL encoding). Use Content-Security-Policy header.",
        "confidence_default": 0.90,
        "severity": "high",
        "cwe": ["CWE-79"],
        "owasp": ["OWASP-TOP10:A07"],
    },
    {
        "name": "ssti_detected",
        "description": "Server-Side Template Injection detected via expression evaluation in response",
        "indicators": [
            {"type": "vuln_test_result", "vuln_type": "Server-Side Template Injection", "weight": 1.0},
            {"type": "vuln_test_result_startswith", "vuln_type_startswith": "Server-Side Template Injection", "weight": 1.0},
        ],
        "vulnerability_type": "Server-Side Template Injection",
        "remediation": "Do not pass user input directly to template engines. Use sandboxed template rendering.",
        "confidence_default": 0.85,
        "severity": "critical",
        "cwe": ["CWE-94"],
        "owasp": ["OWASP-TOP10:A03"],
    },
    {
        "name": "open_redirect",
        "description": "Open redirect vulnerability detected via external domain redirect in Location header or response",
        "indicators": [
            {"type": "vuln_test_result", "vuln_type": "Open Redirect", "weight": 1.0},
        ],
        "vulnerability_type": "Open Redirect",
        "remediation": "Maintain an allowlist of valid redirect targets. Reject URLs that do not match the allowlist.",
        "confidence_default": 0.90,
        "severity": "medium",
        "cwe": ["CWE-601"],
        "owasp": ["OWASP-TOP10:A01"],
    },
    {
        "name": "exposed_dashboard_admin",
        "description": "Admin/login panels exposed without auth on common paths",
        "indicators": [
            {"type": "endpoint", "pattern": "admin", "weight": 0.4},
            {"type": "endpoint", "pattern": "login", "weight": 0.3},
            {"type": "title", "pattern": "admin|dashboard|control panel", "weight": 0.3},
        ],
        "vulnerability_type": "Exposed Admin Panel",
        "remediation": "Restrict admin access to VPN/trusted IPs and enforce strong auth",
        "confidence_default": 0.5,
        "severity": "high",
        "cwe": ["CWE-306"],
        "owasp": ["OWASP-TOP10:A01"],
    },
    {
        "name": "missing_http_headers",
        "description": "Security headers absent from HTTP response",
        "indicators": [
            {"type": "missing_header", "header": "content-security-policy", "weight": 0.3},
            {"type": "missing_header", "header": "strict-transport-security", "weight": 0.2},
            {"type": "missing_header", "header": "x-frame-options", "weight": 0.2},
            {"type": "missing_header", "header": "x-content-type-options", "weight": 0.15},
            {"type": "missing_header", "header": "x-xss-protection", "weight": 0.15},
        ],
        "vulnerability_type": "Missing Security Headers",
        "remediation": "Add recommended security headers via web server config",
        "confidence_default": 0.5,
        "severity": "low",
        "cwe": ["CWE-693"],
        "owasp": ["OWASP-TOP10:A05"],
    },
    {
        "name": "endpoint_info_disclosure",
        "description": "Endpoint responses leak internal paths, error details, or stack traces",
        "indicators": [
            {"type": "status_code", "pattern": "500|403", "weight": 0.3},
            {"type": "response_size", "pattern": "small", "weight": 0.2},
        ],
        "vulnerability_type": "Information Disclosure",
        "remediation": "Sanitize error responses; remove debug endpoints before production",
        "confidence_default": 0.4,
        "severity": "medium",
        "cwe": ["CWE-200"],
        "owasp": ["OWASP-TOP10:A01"],
    },
    {
        "name": "cors_wildcard_origin",
        "description": "CORS policy allows arbitrary origins via wildcard Access-Control-Allow-Origin",
        "indicators": [
            {"type": "response_header", "header": "access-control-allow-origin", "pattern": "^\\*$", "weight": 0.8},
            {"type": "response_header", "header": "access-control-allow-credentials", "pattern": "true", "weight": 0.5},
        ],
        "vulnerability_type": "CORS Misconfiguration",
        "remediation": "Remove wildcard origins when credentials are allowed. Specify exact origins.",
        "confidence_default": 0.8,
        "severity": "medium",
        "cwe": ["CWE-942"],
        "owasp": ["OWASP-TOP10:A01"],
    },
    {
        "name": "cookie_without_secure_flag",
        "description": "Cookies set without the Secure flag, allowing transmission over unencrypted connections",
        "indicators": [
            {"type": "cookie_flag_missing", "flag": "secure", "weight": 0.8},
        ],
        "vulnerability_type": "Insecure Cookie",
        "remediation": "Set the Secure flag on all cookies. Set HttpOnly flag for session cookies.",
        "confidence_default": 0.9,
        "severity": "low",
        "cwe": ["CWE-614"],
        "owasp": ["OWASP-TOP10:A04"],
    },
    {
        "name": "jwt_none_algorithm",
        "description": "JWT token accepted with 'none' algorithm, allowing signature bypass",
        "indicators": [
            {"type": "jwt_algorithm", "pattern": "none", "weight": 1.0},
        ],
        "vulnerability_type": "JWT Algorithm Confusion",
        "remediation": "Reject tokens with 'none' algorithm. Always verify the algorithm against an allowlist.",
        "confidence_default": 0.95,
        "severity": "critical",
        "cwe": ["CWE-345"],
        "owasp": ["OWASP-TOP10:A02"],
    },
    {
        "name": "graphql_introspection_exposed",
        "description": "GraphQL introspection is enabled, exposing the full schema to unauthenticated users",
        "indicators": [
            {"type": "gql_introspection", "weight": 0.9},
        ],
        "vulnerability_type": "GraphQL Introspection Exposed",
        "remediation": "Disable introspection in production or require authentication",
        "confidence_default": 0.9,
        "severity": "medium",
        "cwe": ["CWE-200"],
        "owasp": ["OWASP-TOP10:A01"],
    },
    {
        "name": "debug_endpoint_exposed",
        "description": "Debug, test, or staging endpoints exposed on production server",
        "indicators": [
            {"type": "endpoint", "pattern": "debug|test|staging|dev|phpinfo|server-status", "weight": 0.7},
            {"type": "title", "pattern": "debug|test|phpinfo|development", "weight": 0.3},
        ],
        "vulnerability_type": "Debug Endpoint Exposed",
        "remediation": "Remove debug endpoints and test pages from production deployments.",
        "confidence_default": 0.7,
        "severity": "medium",
        "cwe": ["CWE-489"],
        "owasp": ["OWASP-TOP10:A05"],
    },
    {
        "name": "directory_listing",
        "description": "Directory listing enabled on web server, exposing file structure",
        "indicators": [
            {"type": "response_header", "header": "content-type", "pattern": "text/html", "weight": 0.2},
            {"type": "response_body", "pattern": "<title>index of|directory listing|<a href=\"\\?C=", "weight": 0.5},
        ],
        "vulnerability_type": "Directory Listing Enabled",
        "remediation": "Disable directory listing in web server configuration.",
        "confidence_default": 0.7,
        "severity": "medium",
        "cwe": ["CWE-548"],
        "owasp": ["OWASP-TOP10:A01"],
    },
    {
        "name": "ssrf_cloud_metadata",
        "description": "SSRF detected via cloud metadata endpoint response from AWS, GCP, Azure, Alibaba, or Oracle",
        "indicators": [
            {"type": "vuln_test_result", "vuln_type": "SSRF (Cloud Metadata)", "weight": 1.0},
        ],
        "vulnerability_type": "SSRF (Cloud Metadata)",
        "remediation": "Restrict outbound traffic to internal/cloud metadata IPs. Use network policies to block 169.254.169.254, 100.100.100.200, and metadata.google.internal.",
        "confidence_default": 0.95,
        "severity": "critical",
        "cwe": ["CWE-918"],
        "owasp": ["OWASP-TOP10:A10"],
    },
    {
        "name": "ssrf_internal_network",
        "description": "SSRF detected via internal network response from private IP ranges or port scan indicators",
        "indicators": [
            {"type": "vuln_test_result", "vuln_type": "SSRF (Internal Network)", "weight": 1.0},
        ],
        "vulnerability_type": "SSRF (Internal Network)",
        "remediation": "Implement allowlist-based outbound URL validation. Block private IP ranges.",
        "confidence_default": 0.80,
        "severity": "high",
        "cwe": ["CWE-918"],
        "owasp": ["OWASP-TOP10:A10"],
    },
    {
        "name": "ssrf_dns_rebinding",
        "description": "SSRF detected via DNS rebinding payload resolving to internal IP",
        "indicators": [
            {"type": "vuln_test_result", "vuln_type": "SSRF (DNS Rebinding)", "weight": 1.0},
        ],
        "vulnerability_type": "SSRF (DNS Rebinding)",
        "remediation": "Validate hostnames resolve to non-internal IPs before making requests.",
        "confidence_default": 0.70,
        "severity": "high",
        "cwe": ["CWE-918"],
        "owasp": ["OWASP-TOP10:A10"],
    },
    {
        "name": "command_injection_time",
        "description": "Command injection detected via timing delay from sleep/ping commands",
        "indicators": [
            {"type": "vuln_test_result_startswith", "vuln_type_startswith": "Command Injection (Time-based)", "weight": 1.0},
        ],
        "vulnerability_type": "Command Injection (Time-based)",
        "remediation": "Avoid passing user input to shell commands. Use parameterized APIs instead of OS commands.",
        "confidence_default": 0.85,
        "severity": "critical",
        "cwe": ["CWE-77"],
        "owasp": ["OWASP-TOP10:A03"],
    },
    {
        "name": "command_injection_output",
        "description": "Command injection detected via command output reflected in HTTP response",
        "indicators": [
            {"type": "vuln_test_result", "vuln_type": "Command Injection (Output-based)", "weight": 1.0},
        ],
        "vulnerability_type": "Command Injection (Output-based)",
        "remediation": "Avoid passing user input to shell commands. Use parameterized APIs.",
        "confidence_default": 0.90,
        "severity": "critical",
        "cwe": ["CWE-77"],
        "owasp": ["OWASP-TOP10:A03"],
    },
    {
        "name": "command_injection_env_leak",
        "description": "Command injection detected via environment variable leakage in HTTP response",
        "indicators": [
            {"type": "vuln_test_result", "vuln_type": "Command Injection (Environment Leak)", "weight": 1.0},
        ],
        "vulnerability_type": "Command Injection (Environment Leak)",
        "remediation": "Avoid passing user input to shell commands. Sanitize shell output before reflecting in responses.",
        "confidence_default": 0.85,
        "severity": "high",
        "cwe": ["CWE-77"],
        "owasp": ["OWASP-TOP10:A03"],
    },
    {
        "name": "lfi_path_traversal",
        "description": "Local File Inclusion detected via path traversal payload returning known file content",
        "indicators": [
            {"type": "vuln_test_result", "vuln_type": "LFI (Path Traversal)", "weight": 1.0},
        ],
        "vulnerability_type": "Local File Inclusion (Path Traversal)",
        "remediation": "Use a whitelist of allowed files. Validate file paths against a known base directory.",
        "confidence_default": 0.90,
        "severity": "high",
        "cwe": ["CWE-22"],
        "owasp": ["OWASP-TOP10:A01"],
    },
    {
        "name": "lfi_double_encoding",
        "description": "Local File Inclusion detected via double-encoded traversal payloads",
        "indicators": [
            {"type": "vuln_test_result", "vuln_type": "LFI (Double Encoding)", "weight": 1.0},
        ],
        "vulnerability_type": "Local File Inclusion (Double Encoding)",
        "remediation": "Decode user input before validation. Apply allowlist-based file access controls.",
        "confidence_default": 0.85,
        "severity": "high",
        "cwe": ["CWE-22"],
        "owasp": ["OWASP-TOP10:A01"],
    },
    {
        "name": "lfi_wrapper",
        "description": "Local File Inclusion detected via PHP wrapper protocols (php://filter, file://)",
        "indicators": [
            {"type": "vuln_test_result", "vuln_type": "LFI (Wrapper)", "weight": 1.0},
        ],
        "vulnerability_type": "Local File Inclusion (Wrapper)",
        "remediation": "Disable unnecessary PHP wrappers. Use allowlist-based file access controls.",
        "confidence_default": 0.90,
        "severity": "critical",
        "cwe": ["CWE-22"],
        "owasp": ["OWASP-TOP10:A01"],
    },
    {
        "name": "lfi_config_disclosure",
        "description": "Local File Inclusion detected via configuration file disclosure",
        "indicators": [
            {"type": "vuln_test_result", "vuln_type": "LFI (Configuration Disclosure)", "weight": 1.0},
        ],
        "vulnerability_type": "Local File Inclusion (Configuration Disclosure)",
        "remediation": "Restrict file inclusion to a specific directory. Disable directory traversal.",
        "confidence_default": 0.80,
        "severity": "high",
        "cwe": ["CWE-22"],
        "owasp": ["OWASP-TOP10:A01"],
    },
    {
        "name": "lfi_source_disclosure",
        "description": "Local File Inclusion detected via application source code disclosure",
        "indicators": [
            {"type": "vuln_test_result", "vuln_type": "LFI (Source Disclosure)", "weight": 1.0},
        ],
        "vulnerability_type": "Local File Inclusion (Source Disclosure)",
        "remediation": "Restrict file inclusion to a specific directory. Disable source code display in production.",
        "confidence_default": 0.70,
        "severity": "medium",
        "cwe": ["CWE-22"],
        "owasp": ["OWASP-TOP10:A01"],
    },
    {
        "name": "oob_ssrf_detected",
        "description": "Blind Out-of-Band detected via SSRF to callback host",
        "indicators": [
            {"type": "vuln_test_result", "vuln_type": "OOB (SSRF)", "weight": 1.0},
        ],
        "vulnerability_type": "Out-of-Band SSRF",
        "remediation": "Restrict outbound traffic. Block outbound DNS/HTTP to unknown external hosts.",
        "confidence_default": 0.60,
        "severity": "high",
        "cwe": ["CWE-918"],
        "owasp": ["OWASP-TOP10:A10"],
    },
    {
        "name": "oob_xss_detected",
        "description": "Blind Out-of-Band detected via XSS to callback host",
        "indicators": [
            {"type": "vuln_test_result", "vuln_type": "OOB (XSS)", "weight": 1.0},
        ],
        "vulnerability_type": "Out-of-Band XSS",
        "remediation": "Encode output based on context. Use CSP headers to restrict script sources.",
        "confidence_default": 0.60,
        "severity": "high",
        "cwe": ["CWE-79"],
        "owasp": ["OWASP-TOP10:A07"],
    },
    {
        "name": "oob_time_correlated",
        "description": "Blind Out-of-Band detected via time-correlated interaction",
        "indicators": [
            {"type": "vuln_test_result_startswith", "vuln_type_startswith": "OOB (Time-correlated)", "weight": 1.0},
        ],
        "vulnerability_type": "Out-of-Band (Time-correlated)",
        "remediation": "Implement strict outbound network policies. Monitor for unexpected DNS/HTTP callbacks.",
        "confidence_default": 0.75,
        "severity": "high",
        "cwe": ["CWE-918", "CWE-77"],
        "owasp": ["OWASP-TOP10:A03"],
    },
    {
        "name": "idor_candidate",
        "description": "Endpoint contains ID-like parameters (uuid, int, email) that may be vulnerable to IDOR",
        "indicators": [
            {"type": "endpoint_with_params", "param_pattern": "^id$|^uuid$|^order_id$|^user_id$|^account_id$|^wallet_id$|^booking_id$", "weight": 0.90},
            {"type": "method", "pattern": "GET|POST|PUT|DELETE", "weight": 0.10},
        ],
        "vulnerability_type": "Insecure Direct Object Reference (IDOR)",
        "remediation": "Implement server-side authorization checks for every object access. Never rely on client-supplied IDs alone.",
        "confidence_default": 0.65,
        "severity": "high",
        "cwe": ["CWE-639"],
        "owasp": ["OWASP-TOP10:A01"],
    },
    {
        "name": "auth_bypass_candidate",
        "description": "Endpoint lacks authentication while similar endpoints require it — potential authorization bypass",
        "indicators": [
            {"type": "status_code", "pattern": "200", "weight": 0.3},
            {"type": "endpoint_pattern", "pattern": "/api/|/admin/|/user/|/account/", "weight": 0.6},
            {"type": "auth_missing", "pattern": "no_auth_required", "weight": 0.80},
        ],
        "vulnerability_type": "Broken Access Control",
        "remediation": "Apply consistent authentication and authorization checks across all endpoints.",
        "confidence_default": 0.55,
        "severity": "critical",
        "cwe": ["CWE-284"],
        "owasp": ["OWASP-TOP10:A01"],
    },
    {
        "name": "race_condition_candidate",
        "description": "Endpoint handling payments, transfers, or wallet operations may be vulnerable to race conditions",
        "indicators": [
            {"type": "endpoint_pattern", "pattern": "payment|transfer|wallet|withdraw|deposit|order|checkout|transaction", "weight": 0.75},
            {"type": "method", "pattern": "POST|PUT", "weight": 0.20},
        ],
        "vulnerability_type": "Race Condition",
        "remediation": "Use database-level locking (SELECT FOR UPDATE) or idempotency keys for state-changing operations.",
        "confidence_default": 0.55,
        "severity": "high",
        "cwe": ["CWE-362"],
        "owasp": ["OWASP-TOP10:A01"],
    },
]

GQL_PATTERNS: list[dict[str, Any]] = [
    {
        "name": "graphql_introspection_exposed",
        "description": "GraphQL introspection is enabled, exposing the full schema to unauthenticated users",
        "node_type": "graphql_endpoint",
        "vulnerability_type": "GraphQL Introspection Exposed",
        "remediation": "Disable introspection in production or require authentication",
    },
    {
        "name": "graphql_idor_query",
        "description": "Query operation with IDOR-candidate arguments (userId, email, etc.) may allow unauthorized access to other users\' data",
        "node_type": "graphql_query",
        "idor_arg_threshold": 1,
        "vulnerability_type": "GraphQL IDOR (Query)",
        "remediation": "Verify authorization checks on each resolver; use session-based user identification instead of client-provided IDs",
    },
    {
        "name": "graphql_dangerous_mutation",
        "description": "Mutation with destructive or admin-level name (deleteUser, resetPassword, etc.)",
        "node_type": "graphql_mutation",
        "severity_threshold": "high",
        "vulnerability_type": "Dangerous GraphQL Mutation",
        "remediation": "Restrict dangerous mutations to admin users; require confirmation tokens for destructive operations",
    },
    {
        "name": "graphql_risk_finding",
        "description": "Risk analysis identified a field with elevated severity via name heuristic",
        "node_type": "gql_risk_finding",
        "vulnerability_type": "GraphQL Risk Finding",
        "remediation": "Review each risk finding manually; automated severity is a heuristic, not a verdict",
    },
]


class HypothesisGenerator:
    def __init__(self, llm_client: LLMClient | None = None, notification_manager: Any = None, target_manager: Any = None):
        self.llm = llm_client or LLMClient()
        self._notification_manager = notification_manager
        self.tm = target_manager
        self._vuln_test_results: list[dict[str, Any]] = []
        self._hypothesis_state: dict[str, dict[str, Any]] = {}
        self._stats = {
            "total_generated": 0,
            "total_unique": 0,
            "total_verified": 0,
            "total_rejected": 0,
        }

    def load_persisted_state(self, state_manager: Any) -> None:
        try:
            data = state_manager.read("hypothesis_state.json") or {}
            hyps = data.get("_hg_hypotheses", {})
            if not hyps and data.get("hypotheses"):
                raise ValueError(
                    "hypothesis_state.json uses legacy format ('hypotheses.structure'). "
                    "Run migration: delete the file or manually convert 'hypotheses.structure' entries "
                    "to '_hg_hypotheses' flat format (status:str, confidence:float)."
                )
            for key, state in hyps.items():
                if isinstance(state, dict):
                    self._hypothesis_state[key] = dict(state)
            stats = data.get("_hg_stats", {})
            if stats:
                self._stats.update(stats)
            logger.info("HypothesisGenerator: loaded %d hypotheses from state", len(self._hypothesis_state))
        except ValueError:
            raise
        except Exception as e:
            logger.debug("HypothesisGenerator: no persisted state to load: %s", e)

    def _get_target_manager(self) -> Any:
        if self.tm:
            return self.tm
        
        from framework.state_manager.manager import StateManager
        from framework.target_manager.manager import TargetManager
        
        sm = StateManager()
        return TargetManager(state_manager=sm)

    async def from_graph(self, graph: AttackGraph, domain: str) -> list[Hypothesis]:
        hypotheses: list[Hypothesis] = []
        summary = graph.summary()
        
        # --- Advanced Correlation Intelligence ---
        context_engine = ContextEngine()
        param_discovery = ParameterDiscovery()
        chain_engine = AttackChainEngine()
        
        # 1. Collect JS intelligence and data flows
        analyze_all_js()
        js_dir = get_javascript_dir()
        builder = AttackGraphBuilder()
        
        for js_file in js_dir.glob("*.js"):
            df_analyzer = DataFlowAnalyzer(js_file)
            flows = df_analyzer.analyze()
            param_discovery.discover_from_js(js_file)
            
            for flow in flows:
                ctx = context_engine.get_context(f"js_file:{js_file.name}")
                ctx.js_flows.append(flow)
        
        # 2. Process HTTP responses for context and parameters
        urls = graph.get_urls()
        for url_node in urls:
            endpoint = url_node.label
            response_data = url_node.properties.get("response", {})
            
            http_findings = analyze_http_response(response_data)
            param_discovery.discover_from_http(response_data)
            
            context_engine.correlate(
                endpoint=endpoint,
                response_data=response_data,
                parameters=list(param_discovery.endpoint_map.get(endpoint, EndpointParameters(endpoint)).parameters.values())
            )
            
            ctx = context_engine.get_context(endpoint)
            ctx.http_findings.extend(http_findings)
            
        # Integrate discovered parameters into the AttackGraph
        for endpoint, ep_params in param_discovery.endpoint_map.items():
            endpoint_id = f"endpoint:{endpoint}"
            if endpoint_id not in graph.nodes:
                # Fallback if the endpoint node doesn't exist yet
                graph.add_node(endpoint_id, label=endpoint, node_type="endpoint")
            
            for p_name, p_model in ep_params.parameters.items():
                builder.add_parameter(
                    graph=graph,
                    endpoint_id=endpoint_id,
                    param_name=p_name,
                    param_type=p_model.type,
                    param_location=p_model.location,
                    source="js_discovery" if "js" in endpoint else "http_discovery",
                    confidence=p_model.confidence
                )


        # 3. Build Attack Chains and convert to Hypotheses
        for endpoint, ctx in context_engine.context_map.items():
            chains = chain_engine.build_chains(ctx)
            for chain in chains:
                chain_evidence = [
                    {"text": f"Step {i+1}: {step.description} ({step.evidence})", "source": "attack_chain"}
                    for i, step in enumerate(chain.steps)
                ]
                
                hypotheses.append(Hypothesis(
                    vulnerability_type=chain.vulnerability_type,
                    target=chain.target,
                    confidence=chain.confidence,
                    evidence=chain_evidence,
                    remediation="Consult security guidelines for this vulnerability type.",
                    pattern_name=f"chain_{chain.chain_id}",
                    score=chain.priority_score,
                    default_conf=chain.confidence,
                    confidence_source="attack_chain_engine",
                ))

        # --- Existing Graph-based Hypotheses ---
        tech_map = graph.get_technologies()
        for pattern in HYPOTHESIS_PATTERNS:
            score = self._evaluate_pattern(pattern, graph, urls, tech_map)
            if score >= 0.3:
                hypotheses.append(self._build_hypothesis(pattern, domain, score, urls))

        for pattern in GQL_PATTERNS:
            gql_hs = self._evaluate_gql_pattern(pattern, graph, domain)
            hypotheses.extend(gql_hs)

        llm_hypotheses = await self._llm_hypotheses(graph.rich_summary(), domain)
        hypotheses.extend(llm_hypotheses)

        hypotheses = self._deduplicate_hypotheses(hypotheses)

        import os
        if os.environ.get("ROBINHOOD_MODE") == "1":
            from framework.decision_engine.robinhood_priority import is_excluded_from_reporting
            before = len(hypotheses)
            hypotheses = [h for h in hypotheses if not is_excluded_from_reporting(h.vulnerability_type)]
            if before > len(hypotheses):
                logger.info("HypothesisGenerator: filtered %d excluded hypotheses (Robinhood mode)", before - len(hypotheses))

        if hypotheses and self._notification_manager:
            from framework.notifications.models import NotificationEvent, NotificationMessage, Severity
            new_hyps = hypotheses
            high_conf = [h for h in new_hyps if h.confidence >= 0.8]
            for h in high_conf:
                self._notification_manager.notify(NotificationMessage(
                    event=NotificationEvent.HIGH_CONFIDENCE_FINDING,
                    title="🎯 High Confidence Hypothesis",
                    message=(
                        f"Found {h.vulnerability_type} on {h.target} "
                        f"(confidence: {h.confidence:.0%}, source: {h.confidence_source})"
                    ),
                    severity=Severity.HIGH,
                    metadata={
                        "target": h.target,
                        "finding_type": h.vulnerability_type,
                        "confidence": h.confidence,
                        "score": h.score,
                        "default_conf": h.default_conf,
                        "confidence_source": h.confidence_source,
                    },
                ))
            message = NotificationMessage(
                event=NotificationEvent.HYPOTHESIS_CREATED,
                title="\U0001f52c Hypotheses Generated",
                message=f"{len(hypotheses)} hypotheses for {domain} ({len(high_conf)} high confidence)",
                severity=Severity.INFO,
                metadata={
                    "domain": domain,
                    "count": len(hypotheses),
                    "high_confidence_count": len(high_conf),
                    "types": list({h.vulnerability_type for h in hypotheses}),
                },
            )
            self._notification_manager.notify(message)

        return hypotheses

    def _deduplicate_hypotheses(self, hypotheses: list[Hypothesis]) -> list[Hypothesis]:
        new: list[Hypothesis] = []

        # Integrate with KnowledgeBase for cross-campaign deduplication
        try:
            from framework.knowledge.base import KnowledgeBase
            kb = KnowledgeBase.get_instance()
        except Exception:
            kb = None

        try:
            from framework.state_manager.fp_log import FPLogManager
            from framework.state_manager.manager import StateManager
            fp_log = FPLogManager(StateManager())
            fp_signatures = set()
            for entry in fp_log.get_all():
                sig = entry.get("signature", "")
                if sig:
                    fp_signatures.add(sig)
        except Exception:
            fp_signatures = set()

        for h in hypotheses:
            key = f"{h.vulnerability_type}|{h.target}"
            fp_key = f"{h.vulnerability_type}:{h.target}"
            logger.debug("[DEDUP] item=%s type=%s target=%s conf=%.2f",
                        key, h.vulnerability_type, h.target, h.confidence)
            if key in self._hypothesis_state:
                logger.debug("[DEDUP] REJECT state: already in _hypothesis_state")
                continue

            # Check KnowledgeBase history
            if kb:
                try:
                    from framework.knowledge.models import FindingEntry
                    fe = FindingEntry(
                        finding_id=key,
                        vulnerability_type=h.vulnerability_type,
                        target=h.target,
                        confidence=h.confidence,
                    )
                    all_findings = kb.get_all_findings()
                    logger.debug("[DEDUP] KB has %d findings, checking is_duplicate for key=%s", len(all_findings), key)
                    is_dup = kb.is_duplicate_finding(fe)
                    if is_dup:
                        for kf in all_findings[:5]:
                            logger.debug("[DEDUP]   KB entry: %s (type=%s target=%s)", kf.finding_id, kf.vulnerability_type, kf.target)
                        logger.debug("[DEDUP] REJECT kb: is_duplicate_finding=True for %s", key)
                        continue
                    else:
                        logger.debug("[DEDUP] KB passed for %s", key)
                except Exception as e:
                    logger.debug("[DEDUP] kb check exception: %s", e)

            # Check FP log
            if fp_key in fp_signatures:
                logger.debug("[DEDUP] REJECT fp: signature %s in fp_log", fp_key)
                continue

            self._hypothesis_state[key] = {
                "vulnerability_type": h.vulnerability_type,
                "target": h.target,
                "confidence": h.confidence,
                "status": "pending",
                "first_seen": datetime.now(timezone.utc).isoformat(),
            }
            new.append(h)
            logger.debug("[DEDUP] ACCEPT: stored in state, now %d total", len(self._hypothesis_state))
            if kb:
                try:
                    from framework.knowledge.models import FindingEntry
                    fe = FindingEntry(
                        finding_id=key,
                        vulnerability_type=h.vulnerability_type,
                        target=h.target,
                        confidence=h.confidence,
                        is_duplicate=False,
                        is_false_positive=False,
                    )
                    kb.add_finding(fe)
                except Exception:
                    pass

        self._stats["total_generated"] += len(hypotheses)
        self._stats["total_unique"] += len(new)
        if len(hypotheses) > 0:
            logger.info("dedup: %d in -> %d kept (state=%d)", len(hypotheses), len(new), len(self._hypothesis_state))
        return new

    _VULN_TYPE_ALIASES = {
        "sqli": "sql injection",
        "xss": "cross-site scripting",
        "ssrf": "ssrf",
        "ssti": "server-side template injection",
        "lfi": "lfi",
        "cmdi": "command injection",
        "oob": "out-of-band",
        "open_redirect": "open redirect",
        "idor": "insecure direct object reference",
    }

    @staticmethod
    def _classify_confidence(conf: float) -> str:
        if conf >= 0.95:
            return "confirmed"
        elif conf >= 0.80:
            return "high_probability"
        elif conf >= 0.60:
            return "suspicion"
        else:
            return "rejected"

    @classmethod
    def _normalize_vuln_type(cls, vt: str) -> str:
        vl = vt.lower()
        for short, full in cls._VULN_TYPE_ALIASES.items():
            if short in vl or full in vl:
                return full
        return vl.split("(")[0].strip()

    def feed_vuln_results(self, results: list[dict[str, Any]]) -> None:
        self._vuln_test_results = results
        for r in results:
            vt = r.get("vulnerability_type", "")
            tgt = r.get("target_url", "")
            conf = r.get("confidence", 0.0)
            norm_vt = self._normalize_vuln_type(vt)
            for key, state in list(self._hypothesis_state.items()):
                state_vt = self._normalize_vuln_type(state.get("vulnerability_type", ""))
                state_tgt = state.get("target", "")
                if norm_vt == state_vt and tgt and tgt in state_tgt:
                    old_status = state.get("status", "pending")
                    new_status = self._classify_confidence(conf)
                    if old_status in ("pending",):
                        state["status"] = "tested"
                    if old_status in ("pending", "tested", "suspicion"):
                        state["status"] = new_status
                        if new_status == "confirmed":
                            self._stats["total_verified"] += 1
                        elif new_status == "rejected" and old_status != "rejected":
                            self._stats["total_rejected"] += 1
                    elif old_status in ("high_probability",):
                        if new_status == "confirmed":
                            state["status"] = new_status
                            self._stats["total_verified"] += 1
                    state["test_confidence"] = conf
                    state["last_tested"] = datetime.now(timezone.utc).isoformat()
                    break

    def mark_targets_as_tested(self, tested_targets: list[str]) -> None:
        """Mark pending hypotheses as tested when their target is actively probed."""
        for key, state in self._hypothesis_state.items():
            if state.get("status") != "pending":
                continue
            tgt = state.get("target", "")
            for tt in tested_targets:
                if tt and tgt and tt in tgt:
                    state["status"] = "tested"
                    break

    def get_hypotheses_summary(self) -> dict[str, int]:
        summary = {"total": len(self._hypothesis_state), "pending": 0,
                   "tested": 0, "suspicion": 0, "high_probability": 0,
                   "confirmed": 0, "rejected": 0}
        for key, state in self._hypothesis_state.items():
            s = state.get("status", "pending")
            if s == "pending":
                summary["pending"] += 1
            elif s == "tested":
                summary["tested"] += 1
            elif s == "suspicion":
                summary["suspicion"] += 1
            elif s == "high_probability":
                summary["high_probability"] += 1
            elif s == "confirmed":
                summary["confirmed"] += 1
            elif s == "rejected":
                summary["rejected"] += 1
        # Invariant check
        computed_total = sum(v for k, v in summary.items() if k != "total")
        if computed_total != summary["total"]:
            logger.warning("Hypothesis summary invariant broken: total=%d sum=%d — recomputing",
                          summary["total"], computed_total)
            summary["total"] = computed_total
        return summary

    def get_pending_hypotheses(self, limit: int = 10) -> list[dict[str, Any]]:
        pending = []
        for key, state in self._hypothesis_state.items():
            if state.get("status") in ("pending", "suspicion", "high_probability"):
                pending.append(state)
        pending.sort(key=lambda x: x.get("confidence", 0), reverse=True)
        return pending[:limit]

    def get_findings(self, limit: int = 10) -> list[dict[str, Any]]:
        findings = []
        for key, state in self._hypothesis_state.items():
            if state.get("status") == "confirmed":
                findings.append(state)
        findings.sort(key=lambda x: x.get("test_confidence", 0), reverse=True)
        return findings[:limit]

    def _evaluate_pattern(
        self,
        pattern: dict[str, Any],
        graph: AttackGraph,
        urls: list,
        tech_map: dict[str, list[str]],
    ) -> float:
        score = 0.0
        for indicator in pattern["indicators"]:
            if indicator["type"] == "vuln_test_result":
                matched = any(
                    r.get("vulnerability_type") == indicator["vuln_type"]
                    for r in self._vuln_test_results
                )
                if matched:
                    score += indicator["weight"]
            elif indicator["type"] == "vuln_test_result_startswith":
                matched = any(
                    (r.get("vulnerability_type") or "").startswith(indicator.get("vuln_type_startswith", ""))
                    for r in self._vuln_test_results
                )
                if matched:
                    score += indicator["weight"]
            elif indicator["type"] == "title" and urls:
                import re
                for url_node in urls:
                    title = url_node.properties.get("title", "") or ""
                    if re.search(indicator["pattern"], title, re.IGNORECASE):
                        score += indicator["weight"]
            elif indicator["type"] == "endpoint" and urls:
                for url_node in urls:
                    if indicator["pattern"] in url_node.label.lower():
                        score += indicator["weight"]
            elif indicator["type"] == "status_code" and urls:
                import re
                for url_node in urls:
                    sc = url_node.properties.get("status_code")
                    if sc is not None and re.search(indicator["pattern"], str(sc)):
                        score += indicator["weight"]
            elif indicator["type"] == "response_header" and urls:
                import re
                for url_node in urls:
                    headers = url_node.properties.get("headers", {})
                    val = headers.get(indicator["header"], "")
                    if re.search(indicator["pattern"], str(val), re.IGNORECASE):
                        score += indicator["weight"]
            elif indicator["type"] == "response_body" and urls:
                import re
                for url_node in urls:
                    body = url_node.properties.get("body", "") or ""
                    if re.search(indicator["pattern"], body, re.IGNORECASE):
                        score += indicator["weight"]
            elif indicator["type"] == "missing_header" and urls:
                missing_count = 0
                for url_node in urls:
                    headers = url_node.properties.get("headers", {})
                    if indicator["header"] not in {k.lower() for k in headers}:
                        missing_count += 1
                if missing_count > 0:
                    score += indicator["weight"]
            elif indicator["type"] == "cookie_flag_missing" and urls:
                for url_node in urls:
                    cookies = url_node.properties.get("cookies", {})
                    for cname, cattrs in cookies.items():
                        if isinstance(cattrs, dict):
                            if not cattrs.get(indicator["flag"]):
                                score += indicator["weight"]
        return min(score, 1.0)

    def _build_hypothesis(
        self,
        pattern: dict[str, Any],
        domain: str,
        score: float,
        urls: list,
    ) -> Hypothesis:
        evidence: list[dict[str, str]] = []

        vuln_type = pattern.get("vulnerability_type", "")
        matching_vuln = [
            r for r in self._vuln_test_results
            if r.get("vulnerability_type") == vuln_type
            or r.get("vulnerability_type", "").startswith(vuln_type.split(" (")[0])
        ]
        if matching_vuln:
            for r in matching_vuln[:3]:
                evidence.append({
                    "text": f"[{r.get('vulnerability_type', '')}] param={r.get('parameter', '')} payload={r.get('payload', '')}",
                    "source": "http"
                })
        else:
            matching_urls = [
                u.label for u in urls[:5]
                if any(
                    ind.get("pattern", "").lower() in (u.properties.get("title", "") or "").lower()
                    or ind.get("pattern", "").lower() in u.label.lower()
                    for ind in pattern["indicators"]
                    if ind["type"] in ("endpoint", "title")
                )
            ]
            for url in matching_urls[:3]:
                evidence.append({"text": url, "source": "http"})

        default_conf = pattern.get("confidence_default", 0.5)
        final_conf = round(max(score, default_conf), 2)
        source = "pattern_floor" if final_conf == round(default_conf, 2) and score < default_conf else "evidence_score"
        return Hypothesis(
            vulnerability_type=pattern["vulnerability_type"],
            target=domain,
            confidence=final_conf,
            evidence=evidence,
            remediation=pattern["remediation"],
            pattern_name=pattern["name"],
            score=round(score, 2),
            default_conf=default_conf,
            confidence_source=source,
        )

    def _evaluate_gql_pattern(self, pattern: dict[str, Any], graph: AttackGraph, domain: str) -> list[Hypothesis]:
        node_type = pattern["node_type"]
        results: list[Hypothesis] = []

        for node in graph.nodes.values():
            if node.node_type != node_type:
                continue

            if node_type == "graphql_endpoint":
                results.append(Hypothesis(
                    vulnerability_type=pattern["vulnerability_type"],
                    target=node.label,
                    confidence=0.9,
                    evidence=[{"text": node.label, "source": "http"}],
                    remediation=pattern["remediation"],
                    pattern_name=pattern["name"],
                    score=0.9,
                    default_conf=0.9,
                    confidence_source="hardcoded",
                ))

            elif node_type == "graphql_query":
                args = node.properties.get("args", [])
                idor_candidates = [a for a in args if a.lower() in {
                    "id", "userid", "user_id", "accountid", "account_id",
                    "email", "uid", "uuid", "guid",
                }]
                if len(idor_candidates) >= pattern.get("idor_arg_threshold", 1):
                    results.append(Hypothesis(
                        vulnerability_type=pattern["vulnerability_type"],
                        target=f"{domain} - query {node.properties.get('label', node.label)}",
                        confidence=0.5,
                        evidence=[{"text": f"Query has IDOR-candidate args: {', '.join(idor_candidates)}", "source": "http"}],
                        remediation=pattern["remediation"],
                        pattern_name=pattern["name"],
                        score=0.5,
                        default_conf=0.5,
                        confidence_source="hardcoded",
                    ))

            elif node_type == "graphql_mutation":
                results.append(Hypothesis(
                    vulnerability_type=pattern["vulnerability_type"],
                    target=f"{domain} - mutation {node.label}",
                    confidence=0.7,
                    evidence=[{"text": node.label, "source": "http"}],
                    remediation=pattern["remediation"],
                    pattern_name=pattern["name"],
                    score=0.7,
                    default_conf=0.7,
                    confidence_source="hardcoded",
                ))

            elif node_type == "gql_risk_finding":
                severity = node.properties.get("severity", "info")
                if severity in ("critical", "high", "medium"):
                    conf = {"critical": 0.8, "high": 0.6, "medium": 0.4}.get(severity, 0.3)
                    results.append(Hypothesis(
                        vulnerability_type=pattern["vulnerability_type"],
                        target=f"{domain} - {node.properties.get('label', node.label)}",
                        confidence=conf,
                        evidence=[{"text": node.properties.get("detail", "") or node.label, "source": "http"}],
                        remediation=pattern["remediation"],
                        pattern_name=pattern["name"],
                        score=conf,
                        default_conf=conf,
                        confidence_source="severity_based",
                    ))

        return results

    async def _llm_hypotheses(self, graph_summary: dict[str, Any], domain: str) -> list[Hypothesis]:
        provider = getattr(self.llm, '_provider', self.llm)
        if isinstance(provider, MockProvider):
            return []
        try:
            render_result = render_prompt(
                "hypothesis.attack_surface_analysis",
                {"domain": domain, "graph_summary": json.dumps(graph_summary, indent=2)},
            )
        
            result = await self.llm.generate_json(
                prompt=render_result.rendered_prompt,
                system=render_result.rendered_system,
            )
            items = result if isinstance(result, list) else result.get("hypotheses", [])
            return [
                Hypothesis(
                    vulnerability_type=item.get("vulnerability_type", "Unknown"),
                    target=item.get("target", domain),
                    confidence=float(item.get("confidence", 0.1)),
                    evidence=[{"text": e, "source": "llm"} for e in item.get("evidence", [])],
                    remediation=item.get("remediation", ""),
                    pattern_name="llm_generated",
                    score=0.0,
                    default_conf=float(item.get("confidence", 0.1)),
                    confidence_source="llm",
                )
                for item in items
            ]
        except Exception as e:
            logger.warning("LLM hypothesis generation failed: %s", e)
            return []

    def to_report(self, hypotheses: list[Hypothesis], domain: str) -> str:
        lines = [
            f"# Hypothesis Report: {domain}",
            f"Generated: {datetime.now(timezone.utc).isoformat()}",
            f"Total hypotheses: {len(hypotheses)}",
            "",
        ]
        for h in hypotheses:
            evidence_strs = []
            for ev in h.evidence:
                if isinstance(ev, dict):
                    text = ev.get("text", "")
                    source = ev.get("source", "")
                    evidence_strs.append(f"[{source}] {text}" if source else text)
                else:
                    evidence_strs.append(str(ev))
            lines.extend([
                f"## {h.vulnerability_type} (confidence: {h.confidence:.0%})",
                f"Target: {h.target}",
                f"Pattern: {h.pattern_name}",
                f"Score: {h.score} | Default: {h.default_conf} | Source: {h.confidence_source}",
                f"Evidence: {', '.join(evidence_strs) if evidence_strs else 'N/A'}",
                f"Remediation: {h.remediation}",
                "",
            ])
        return "\n".join(lines)
