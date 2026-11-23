from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any, NamedTuple
from pyjsparser import parse

from framework.paths import get_javascript_dir

logger = logging.getLogger(__name__)

class JSFinding(NamedTuple):
    type: str
    value: str
    confidence: float
    context: str = ""
    metadata: dict[str, Any] = {}

class JSAnalyzer:
    def __init__(self, artifacts_dir: str | Path | None = None):
        self.artifacts_dir = Path(artifacts_dir if artifacts_dir is not None else get_javascript_dir())
        
        # Secret patterns (Regex but used as a fallback or within AST structures)
        self.secret_patterns = {
            "AWS_KEY": r"AKIA[0-9A-Z]{16}",
            "AWS_SECRET": r"([^A-Za-z0-9/+=])([A-Za-z0-9/+=]{40})([^A-Za-z0-9/+=])",
            "GCP_API_KEY": r"AIza[0-9A-Za-z-_]{35}",
            "FIREBASE_API_KEY": r"AIza[0-9A-Za-z-_]{35}",
            "STRIPE_KEY": r"sk_live_[0-9a-zA-Z]{24}",
            "JWT": r"eyJ[A-Za-z0-9-_=]+\.[A-Za-z0-9-_=]+\.?[A-Za-z0-9-_.+/=]*",
            "GENERIC_SECRET": r"(?i)(secret|api_key|apikey|auth_token|access_token|bearer)\s*[:=]\s*['\"]([a-zA-Z0-9_\-\.~]{16,})['\"]",
        }
        
        self.internal_domain_patterns = [
            r"\.internal", r"\.local", r"localhost", r"127\.0\.0\.1", r"10\.\d+", r"172\.(1[6-9]|2[0-9]|3[0-1])\.\d+", r"192\.168\.\d+"
        ]

    def analyze_file(self, js_file: Path) -> list[JSFinding]:
        findings: list[JSFinding] = []
        try:
            content = js_file.read_text(errors="ignore")
            
            # 1. AST-based extraction
            ast_findings = self._analyze_ast(content)
            findings.extend(ast_findings)
            
            # 2. Regex-based fallback for secrets (since they are often just strings)
            secret_findings = self._extract_secrets(content)
            findings.extend(secret_findings)
            
            # 3. Internal domains extraction
            domain_findings = self._extract_internal_domains(content)
            findings.extend(domain_findings)
            
        except Exception as e:
            logger.error("JSAnalyzer: failed to analyze %s: %s", js_file, e)
            
        return findings

    def _analyze_ast(self, content: str) -> list[JSFinding]:
        findings: list[JSFinding] = []

        # Try Node.js parser first (modern ES6+ support)
        try:
            from framework.auth.providers.nodejs_parser import NodeJSParser
            node_parser = NodeJSParser()
            if node_parser.is_available:
                import tempfile
                with tempfile.NamedTemporaryFile(mode="w", suffix=".js", delete=False) as f:
                    f.write(content)
                    tmp_path = Path(f.name)
                result = node_parser.parse_file(tmp_path)
                tmp_path.unlink(missing_ok=True)
                for ep in result.get("endpoints", []):
                    findings.append(JSFinding("endpoint", ep, 0.85, context="Node.js AST"))
                for secret in result.get("secrets", []):
                    findings.append(JSFinding("secret", secret, 0.75, context="Node.js AST"))
                for gql in result.get("graphql_snippets", []):
                    findings.append(JSFinding("graphql", gql, 0.80, context="Node.js AST"))
                if findings:
                    return findings
        except Exception:
            pass

        # Fallback: pyjsparser (ECMA5 only)
        try:
            ast = parse(content)
            
            # We traverse the AST looking for string literals that look like endpoints or GraphQL
            def walk(node):
                if not isinstance(node, dict):
                    return
                
                # Check for string literals
                if node.get("type") == "Literal" and isinstance(node.get("value"), str):
                    val = node["value"]
                    
                    # Endpoint detection
                    if self._is_endpoint(val):
                        findings.append(JSFinding("endpoint", val, 0.8, context="AST Literal"))
                    
                    # GraphQL detection
                    if self._is_graphql(val):
                        findings.append(JSFinding("graphql", val, 0.9, context="AST Literal"))

                    if self._is_oauth(val):
                        findings.append(JSFinding("endpoint", val, 0.85, context="OAuth URL"))
                    
                    # Secret detection via AST value
                    for name, pattern in self.secret_patterns.items():
                        if re.search(pattern, val):
                            findings.append(JSFinding("secret", val, 0.7, context=f"AST Literal ({name})", metadata={"secret_type": name}))

                for key, value in node.items():
                    if isinstance(value, list):
                        for item in value:
                            walk(item)
                    elif isinstance(value, dict):
                        walk(value)

            walk(ast)
        except Exception as e:
            logger.debug("JSAnalyzer: AST parsing failed: %s", e)
            
        return findings

    def _is_endpoint(self, val: str) -> bool:
        if not val.startswith("/"):
            return False
        val_lower = val.lower()
        if any(p in val_lower for p in [
            "/api/", "/v1/", "/v2/", "/v3/", "/graphql", "/gql",
            "/auth/", "/admin/", "/oauth", "/openid", "/login",
            "/swagger", "/openapi", "/api-docs",
        ]):
            return True
        if len(val) > 3 and "/" in val[1:]:
            return True
        return False

    def _is_graphql(self, val: str) -> bool:
        val_lower = val.lower()
        if "graphql" in val_lower:
            return True
        if any(k in val_lower for k in ["mutation", "query", "subscription", "fragment"]) and "{" in val:
            return True
        return False

    def _is_oauth(self, val: str) -> bool:
        """Detect OAuth/OIDC related URLs."""
        val_lower = val.lower()
        return any(p in val_lower for p in [
            "/oauth", "/openid", "/authorize", "/token",
            "/.well-known/", "client_id", "redirect_uri",
        ])

    def _extract_secrets(self, content: str) -> list[JSFinding]:
        findings: list[JSFinding] = []
        for name, pattern in self.secret_patterns.items():
            for match in re.finditer(pattern, content):
                findings.append(JSFinding("secret", match.group(), 0.7, context="Regex", metadata={"secret_type": name}))
        return findings

    def _extract_internal_domains(self, content: str) -> list[JSFinding]:
        findings: list[JSFinding] = []
        # Simple domain regex
        domain_regex = r"([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})"
        for match in re.finditer(domain_regex, content):
            domain = match.group(1)
            if any(re.search(p, domain) for p in self.internal_domain_patterns):
                findings.append(JSFinding("internal_domain", domain, 0.9, context="Regex"))
        return findings

    def normalize_endpoint(self, endpoint: str) -> str:
        # Replace digits with {id}
        normalized = re.sub(r"/\d+", "/{id}", endpoint)
        # Replace UUIDs
        normalized = re.sub(r"/[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}", "/{id}", normalized)
        return normalized

def analyze_all_js(artifacts_dir: str | Path | None = None) -> dict[str, Any]:
    analyzer = JSAnalyzer(artifacts_dir)
    all_findings = []

    js_dir = analyzer.artifacts_dir
    if not js_dir.exists():
        return {"endpoints": [], "secrets": [], "graphql": [], "internal_domains": [], "summary": {}}
        
    for js_file in js_dir.glob("*.js"):
        findings = analyzer.analyze_file(js_file)
        all_findings.extend(findings)
        
    # Process findings
    endpoints = set()
    secrets = []
    graphql = []
    internal_domains = set()
    
    for f in all_findings:
        if f.type == "endpoint":
            endpoints.add(analyzer.normalize_endpoint(f.value))
        elif f.type == "secret":
            secrets.append({"value": f.value, "type": f.metadata.get("secret_type"), "confidence": f.confidence})
        elif f.type == "graphql":
            graphql.append(f.value)
        elif f.type == "internal_domain":
            internal_domains.add(f.value)
            
    return {
        "endpoints": list(endpoints),
        "secrets": secrets,
        "graphql": list(graphql),
        "internal_domains": list(internal_domains),
        "summary": {
            "total_js_files": len(list(js_dir.glob("*.js"))),
            "total_findings": len(all_findings),
            "unique_endpoints": len(endpoints),
            "secrets_count": len(secrets),
        }
    }
