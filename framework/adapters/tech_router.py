from __future__ import annotations

import logging
import re
from typing import Any

logger = logging.getLogger(__name__)

TECH_TO_VULN: dict[str, list[str]] = {
    "php": ["sqli", "lfi", "ssti", "cmdi", "xss"],
    "django": ["sqli", "xss", "ssti"],
    "flask": ["ssti", "xss", "open_redirect"],
    "jinja2": ["ssti"],
    "express": ["xss", "sqli", "ssrf"],
    "react": ["xss"],
    "angular": ["xss", "open_redirect"],
    "vue": ["xss"],
    "jquery": ["xss"],
    "wordpress": ["sqli", "xss", "lfi", "cmdi"],
    "joomla": ["sqli", "xss", "lfi"],
    "drupal": ["sqli", "xss", "ssti"],
    "shopify": ["xss", "open_redirect"],
    "magento": ["sqli", "xss", "lfi"],
    "apache": ["lfi", "open_redirect"],
    "nginx": ["lfi", "open_redirect", "ssrf"],
    "iis": ["lfi", "cmdi"],
    "tomcat": ["lfi", "ssrf"],
    "java": ["ssti", "ssrf", "lfi"],
    "spring": ["ssti", "ssrf", "lfi", "xss"],
    "ruby": ["ssti", "xss"],
    "rails": ["ssti", "sqli", "xss"],
    "python": ["ssti", "cmdi", "ssrf", "xss"],
    "node.js": ["xss", "ssrf", "sqli"],
    "next.js": ["xss", "ssrf"],
    "nuxt.js": ["xss", "ssrf"],
    "gatsby": ["xss"],
    "graphql": ["sqli", "xss", "ssrf"],
    "mysql": ["sqli"],
    "postgresql": ["sqli"],
    "mariadb": ["sqli"],
    "mssql": ["sqli"],
    "oracle-db": ["sqli"],
    "sqlite": ["sqli"],
    "mongodb": ["sqli", "ssrf"],
    "redis": ["ssrf", "cmdi"],
    "elasticsearch": ["ssrf"],
    "docker": ["ssrf", "lfi", "cmdi"],
    "kubernetes": ["ssrf", "lfi"],
    "aws": ["ssrf"],
    "gcp": ["ssrf"],
    "azure": ["ssrf"],
    "cloudflare": ["open_redirect", "ssrf"],
    "fastly": ["open_redirect"],
    "akamai": ["open_redirect"],
    "varnish": ["ssrf"],
    "haproxy": ["ssrf"],
    "phpmyadmin": ["sqli", "cmdi", "lfi"],
    "jenkins": ["cmdi", "lfi", "ssrf"],
    "gitlab": ["sqli", "ssrf"],
    "grafana": ["lfi", "ssrf"],
    "prometheus": ["ssrf", "lfi"],
    "kibana": ["lfi", "ssrf", "cmdi"],
    "consul": ["ssrf", "cmdi"],
    "vault": ["ssrf"],
    "swagger": ["xss", "open_redirect"],
    "swagger-ui": ["xss"],
    "asp.net": ["xss", "lfi", "sqli", "ssrf"],
    "perl": ["ssti", "cmdi"],
    "go": ["xss", "ssrf"],
    "rust": ["ssrf"],
}

ALL_ADAPTERS = ["sqli", "xss", "ssti", "open_redirect", "ssrf", "cmdi", "lfi", "oob"]

HEADER_FINGERPRINTS: list[dict[str, Any]] = [
    {"name": "nginx", "headers": {"server": re.compile(r"nginx", re.I)}},
    {"name": "apache", "headers": {"server": re.compile(r"apache", re.I)}},
    {"name": "iis", "headers": {"server": re.compile(r"iis|microsoft-iis", re.I)}},
    {"name": "cloudflare", "headers": {"server": re.compile(r"cloudflare", re.I)}},
    {"name": "php", "headers": {"x-powered-by": re.compile(r"php", re.I)}},
    {"name": "asp.net", "headers": {"x-powered-by": re.compile(r"asp\.net", re.I)}},
    {"name": "python", "headers": {"server": re.compile(r"python|gunicorn|uvicorn|waitress", re.I)}},
    {"name": "java", "headers": {"server": re.compile(r"java|tomcat|jetty|wildfly", re.I)}},
    {"name": "node.js", "headers": {"server": re.compile(r"node\.js|express", re.I)}},
    {"name": "django", "headers": {"server": re.compile(r"wsgi|gunicorn", re.I)}},
    {"name": "flask", "headers": {"server": re.compile(r"werkzeug", re.I)}},
    {"name": "wordpress", "headers": {"x-powered-by": re.compile(r"wordpress", re.I)}},
    {"name": "varnish", "headers": {"via": re.compile(r"varnish", re.I)}},
    {"name": "haproxy", "headers": {"x-served-by": re.compile(r".+"), "x-cache": re.compile(r".+")}},
    {"name": "fastly", "headers": {"x-served-by": re.compile(r"cache-.+"), "x-cache": re.compile(r"miss|hit")}},
    {"name": "akamai", "headers": {"x-akamai-transformed": re.compile(r".+")}},
]


class TechAwareVulnRouter:
    def __init__(self, attack_graph: Any) -> None:
        self.attack_graph = attack_graph
        self._technologies: dict[str, list[str]] = {}
        self._url_tech_map: dict[str, list[str]] = {}
        self._refresh()

    def _refresh(self) -> None:
        self._technologies = self.attack_graph.get_technologies()
        self._url_tech_map = {}
        for node in self.attack_graph.nodes.values():
            techs = node.properties.get("tech", [])
            if isinstance(techs, list) and techs:
                self._url_tech_map[node.label] = [t.lower() for t in techs]

    def get_technologies(self) -> dict[str, list[str]]:
        return dict(self._technologies)

    def get_url_technologies(self) -> dict[str, list[str]]:
        return dict(self._url_tech_map)

    def get_prioritized_adapters(self) -> list[str]:
        detected = set()
        for t in self._technologies:
            tl = t.lower()
            vulns = TECH_TO_VULN.get(tl, [])
            detected.update(vulns)

        if not detected:
            return list(ALL_ADAPTERS)

        prioritized: list[str] = []
        for adapter in ALL_ADAPTERS:
            if adapter in detected:
                prioritized.append(adapter)
        for adapter in ALL_ADAPTERS:
            if adapter not in prioritized:
                prioritized.append(adapter)

        return prioritized

    def get_vulnerability_scores(self) -> dict[str, float]:
        scores: dict[str, float] = {}

        for t in self._technologies:
            tl = t.lower()
            vulns = TECH_TO_VULN.get(tl, [])
            for v in vulns:
                scores[v] = scores.get(v, 0.0) + 1.0

        if not scores:
            return {a: 0.5 for a in ALL_ADAPTERS}

        max_count = max(scores.values()) if scores else 1
        return {a: round(scores.get(a, 0.0) / max_count, 2) for a in ALL_ADAPTERS}

    def get_recommended_timeouts(self) -> dict[str, int]:
        has_oob = False
        has_ssrf = False
        has_ssti = False

        for t in self._technologies:
            tl = t.lower()
            vulns = TECH_TO_VULN.get(tl, [])
            if "ssrf" in vulns:
                has_ssrf = True
            if "ssti" in vulns:
                has_ssti = True
            if "oob" in vulns:
                has_oob = True

        timeouts: dict[str, int] = {}
        for adapter in ALL_ADAPTERS:
            if adapter == "ssrf" and has_ssrf:
                timeouts[adapter] = 45
            elif adapter == "ssti" and has_ssti:
                timeouts[adapter] = 40
            elif adapter == "oob" and has_oob:
                timeouts[adapter] = 60
            elif adapter == "cmdi":
                timeouts[adapter] = 35
            else:
                timeouts[adapter] = 30
        return timeouts

    def get_technologies_summary(self) -> str:
        if not self._technologies:
            return "No technologies detected"

        parts: list[str] = []
        for tech, urls in sorted(self._technologies.items()):
            parts.append(f"{tech} ({len(urls)} URLs)")
        return f"Technologies: {' | '.join(parts)}"

    def get_high_value_targets(self, min_techs: int = 2) -> list[str]:
        return [
            url for url, techs in self._url_tech_map.items()
            if len(techs) >= min_techs
        ]

    def get_detailed_insights(self) -> list[dict[str, Any]]:
        insights: list[dict[str, Any]] = []
        vuln_scores = self.get_vulnerability_scores()
        top_vulns = sorted(vuln_scores.items(), key=lambda x: x[1], reverse=True)
        detected_techs_lower = {t.lower() for t in self._technologies}

        for vuln_type, score in top_vulns:
            if score > 0:
                contributing_techs = [
                    t for t in TECH_TO_VULN
                    if vuln_type in TECH_TO_VULN[t] and t in detected_techs_lower
                ]
                insights.append({
                    "type": "vulnerability_probability",
                    "vulnerability_type": vuln_type,
                    "score": score,
                    "contributing_technologies": contributing_techs[:5],
                })

        return insights

    def get_discovery_insights(self) -> list[str]:
        insights: list[str] = []
        vuln_scores = self.get_vulnerability_scores()
        top_vulns = sorted(vuln_scores.items(), key=lambda x: x[1], reverse=True)

        for vuln_type, score in top_vulns[:3]:
            if score > 0.5:
                insights.append(
                    f"High probability of {vuln_type} based on detected technologies (score: {score:.1f})"
                )

        high_value = self.get_high_value_targets(min_techs=3)
        if high_value:
            insights.append(
                f"Found {len(high_value)} high-value targets with 3+ technologies"
            )

        return insights

    def get_fingerprinted_technologies(self, headers: dict[str, str]) -> list[str]:
        detected: list[str] = []
        for fp in HEADER_FINGERPRINTS:
            name = fp["name"]
            matched = True
            for header, pattern in fp["headers"].items():
                value = headers.get(header, "")
                if not pattern.search(value):
                    matched = False
                    break
            if matched:
                detected.append(name)
        return detected

    def get_relevant_urls(self, vuln_type: str) -> list[str]:
        relevant: set[str] = set()
        for tech, urls in self._technologies.items():
            tl = tech.lower()
            if vuln_type in TECH_TO_VULN.get(tl, []):
                relevant.update(urls)
        return list(relevant)


class TechnologyFingerprinter:
    def __init__(self) -> None:
        self._signatures: dict[str, list[dict[str, Any]]] = {}
        self._initialize_signatures()

    def _initialize_signatures(self) -> None:
        self._signatures = {
            "php": [
                {"type": "header", "pattern": {"x-powered-by": re.compile(r"php", re.I)}},
                {"type": "extension", "pattern": re.compile(r"\.php(?:[?/]|$)", re.I)},
                {"type": "cookie", "pattern": re.compile(r"phpsessid", re.I)},
            ],
            "asp.net": [
                {"type": "header", "pattern": {"x-powered-by": re.compile(r"asp\.net", re.I)}},
                {"type": "header", "pattern": {"x-aspnet-version": re.compile(r".+", re.I)}},
                {"type": "extension", "pattern": re.compile(r"\.aspx?(?:[?/]|$)", re.I)},
                {"type": "cookie", "pattern": re.compile(r"asp\.net_sessionid|\.aspstate", re.I)},
            ],
            "java": [
                {"type": "header", "pattern": {"server": re.compile(r"java|tomcat|jetty|wildfly", re.I)}},
                {"type": "header", "pattern": {"x-powered-by": re.compile(r"jsp|servlet", re.I)}},
                {"type": "extension", "pattern": re.compile(r"\.jsp(?:[?/]|$)", re.I)},
                {"type": "cookie", "pattern": re.compile(r"jsessionid", re.I)},
            ],
            "django": [
                {"type": "header", "pattern": {"server": re.compile(r"wsgi|gunicorn", re.I)}},
                {"type": "cookie", "pattern": re.compile(r"csrftoken|sessionid", re.I)},
                {"type": "header", "pattern": {"x-frame-options": re.compile(r"deny|sameorigin", re.I)}},
            ],
            "flask": [
                {"type": "header", "pattern": {"server": re.compile(r"werkzeug", re.I)}},
                {"type": "cookie", "pattern": re.compile(r"session", re.I)},
            ],
            "wordpress": [
                {"type": "header", "pattern": {"x-powered-by": re.compile(r"wordpress", re.I)}},
                {"type": "cookie", "pattern": re.compile(r"wordpress_|wp-", re.I)},
                {"type": "path", "pattern": re.compile(r"/wp-content|/wp-includes|/wp-admin", re.I)},
            ],
            "nginx": [
                {"type": "header", "pattern": {"server": re.compile(r"nginx", re.I)}},
            ],
            "apache": [
                {"type": "header", "pattern": {"server": re.compile(r"apache", re.I)}},
            ],
            "express": [
                {"type": "header", "pattern": {"x-powered-by": re.compile(r"express", re.I)}},
            ],
            "graphql": [
                {"type": "path", "pattern": re.compile(r"/graphql|/gql|/v1/graphql", re.I)},
                {"type": "header", "pattern": {"content-type": re.compile(r"application/graphql", re.I)}},
            ],
            "swagger": [
                {"type": "path", "pattern": re.compile(r"/swagger|/api-docs|/openapi", re.I)},
            ],
            "jenkins": [
                {"type": "header", "pattern": {"x-jenkins": re.compile(r".+", re.I)}},
                {"type": "cookie", "pattern": re.compile(r"jenkins", re.I)},
            ],
            "iis": [
                {"type": "header", "pattern": {"server": re.compile(r"microsoft-iis|iis", re.I)}},
                {"type": "header", "pattern": {"x-powered-by": re.compile(r"asp\.net", re.I)}},
            ],
            "cloudflare": [
                {"type": "header", "pattern": {"server": re.compile(r"cloudflare", re.I)}},
                {"type": "header", "pattern": {"cf-ray": re.compile(r".+", re.I)}},
            ],
        }

    def fingerprint(self, url: str, headers: dict[str, str],
                    cookies: dict[str, str] | None = None,
                    body: str = "", paths: list[str] | None = None) -> list[dict[str, Any]]:
        detected: list[dict[str, Any]] = []

        for tech_name, signatures in self._signatures.items():
            tech_score = 0.0
            matched_signatures: list[str] = []

            for sig in signatures:
                sig_type = sig.get("type")
                pattern = sig.get("pattern")

                if sig_type == "header" and isinstance(pattern, dict):
                    for header, regex in pattern.items():
                        value = headers.get(header, "")
                        if regex.search(value):
                            tech_score += 1.0
                            matched_signatures.append(f"header:{header}")

                elif sig_type == "extension" and isinstance(pattern, re.Pattern):
                    if pattern.search(url):
                        tech_score += 0.8
                        matched_signatures.append("extension")

                elif sig_type == "cookie" and isinstance(pattern, re.Pattern):
                    cookie_values = cookies or {}
                    if any(pattern.search(k) for k in cookie_values):
                        tech_score += 0.9
                        matched_signatures.append("cookie")

                elif sig_type == "path" and isinstance(pattern, re.Pattern):
                    all_paths = paths or []
                    if urllib_path := url.split("?")[0]:
                        all_paths.append(urllib_path)
                    if any(pattern.search(p) for p in all_paths):
                        tech_score += 0.7
                        matched_signatures.append("path")

            if tech_score >= 0.5:
                detected.append({
                    "technology": tech_name,
                    "confidence": round(min(tech_score / len(signatures), 1.0), 2),
                    "signatures_matched": matched_signatures,
                    "signatures_total": len(signatures),
                })

        detected.sort(key=lambda x: x["confidence"], reverse=True)
        return detected

    def get_signature_count(self) -> int:
        return len(self._signatures)

    def get_technologies_supported(self) -> list[str]:
        return sorted(self._signatures.keys())

TECH_DISCOVERY_PATHS: dict[str, list[str]] = {
    "wordpress": [
        "/wp-admin/", "/wp-content/", "/wp-includes/", "/wp-json/",
        "/xmlrpc.php", "/wp-login.php", "/wp-config.php.bak",
        "/wp-content/debug.log", "/wp-content/uploads/",
    ],
    "drupal": [
        "/user/login", "/node/1", "/admin", "/modules/",
        "/sites/default/files/", "/sites/default/settings.php",
    ],
    "joomla": [
        "/administrator/", "/index.php?option=com_users",
        "/components/", "/modules/", "/templates/",
    ],
    "phpmyadmin": [
        "/phpmyadmin/", "/pma/", "/admin/phpmyadmin/",
    ],
    "graphql": [
        "/graphql", "/graphiql", "/graphql/console",
        "/v1/graphql", "/v2/graphql", "/gql",
        "/graphql?query=", "/api/graphql",
    ],
    "swagger": [
        "/swagger", "/swagger-ui/", "/api-docs", "/swagger/v1/swagger.json",
        "/openapi.json", "/swagger.json", "/api/swagger",
    ],
    "jenkins": [
        "/jenkins/", "/jenkins/login", "/jenkins/api/json",
    ],
    "php": [
        "/info.php", "/phpinfo.php", "/test.php",
        "/.git/config", "/.env", "/composer.json",
    ],
    "asp.net": [
        "/web.config", "/trace.axd", "/elmah.axd",
    ],
    "spring": [
        "/actuator", "/actuator/health", "/actuator/env",
        "/actuator/info", "/actuator/beans", "/actuator/mappings",
        "/api/", "/api/v1/", "/api/v2/", "/api/v3/",
        "/swagger-ui.html", "/v2/api-docs", "/v3/api-docs",
    ],
    "docker": [
        "/docker-compose.yml", "/Dockerfile", "/.dockerignore",
    ],
    "kubernetes": [
        "/.kube/config", "/api/v1",
    ],
    "aws": [
        "/.aws/credentials", "/aws.yml",
    ],
    "python": [
        "/api/", "/api/v1/", "/api/v2/",
        "/admin/", "/manage/", "/health/", "/healthcheck/",
        "/.env", "/debug/", "/status/",
    ],
    "django": [
        "/admin/", "/api/", "/api/v1/", "/api/v2/",
        "/graphql", "/health/", "/healthcheck/",
        "/static/admin/", "/media/",
    ],
    "flask": [
        "/api/", "/api/v1/", "/health/",
        "/admin/", "/.env",
    ],
    "express": [
        "/api/", "/api/v1/", "/api/v2/",
        "/graphql", "/health/", "/status/",
        "/.env", "/admin/",
    ],
    "next.js": [
        "/api/", "/api/auth/", "/_next/",
    ],
    "nuxt.js": [
        "/api/", "/_nuxt/",
    ],
    "java": [
        "/api/", "/api/v1/", "/api/v2/",
        "/actuator/", "/actuator/health/",
        "/swagger-ui.html", "/v2/api-docs", "/v3/api-docs",
    ],
    "tomcat": [
        "/manager/html", "/examples/", "/docs/",
    ],
    "nginx": [
        "/nginx-status", "/status", "/health",
    ],
    "apache": [
        "/server-status", "/server-info",
    ],
    "iis": [
        "/iisstart.htm", "/aspnet_client/",
    ],
    "cloudflare": [
        "/cdn-cgi/trace", "/cdn-cgi/",
    ],
    "mongodb": [
        "/api/", "/graphql",
    ],
    "redis": [
        "/api/", "/cache/",
    ],
}

TECH_ATTACK_VECTORS: dict[str, list[str]] = {
    "wordpress": ["sqli", "xss", "lfi", "cmdi", "ssrf"],
    "php": ["lfi", "ssti", "sqli", "cmdi", "xss"],
    "asp.net": ["sqli", "xss", "lfi", "ssrf"],
    "java": ["ssti", "lfi", "ssrf", "xss"],
    "spring": ["ssti", "ssrf", "lfi", "xss"],
    "django": ["sqli", "ssti", "xss"],
    "flask": ["ssti", "xss", "open_redirect"],
    "express": ["xss", "sqli", "ssrf"],
    "graphql": ["sqli", "ssrf", "xss"],
    "swagger": ["xss", "open_redirect"],
    "jenkins": ["cmdi", "lfi", "ssrf"],
    "docker": ["ssrf", "lfi", "cmdi"],
    "kubernetes": ["ssrf", "lfi"],
    "aws": ["ssrf"],
    "cloudflare": ["open_redirect", "ssrf"],
    "nginx": ["lfi", "open_redirect", "ssrf"],
    "apache": ["lfi", "open_redirect"],
    "tomcat": ["lfi", "ssrf"],
    "mysql": ["sqli"],
    "postgresql": ["sqli"],
    "mongodb": ["sqli", "ssrf"],
    "redis": ["ssrf", "cmdi"],
}


API_ENDPOINT_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r'["\'](https?://[^"\']+(?:api|v\d+|rest|graphql)[^"\']*)["\']', re.I),
    re.compile(r'["\'](/[^"\']*(?:api|v\d+|rest|graphql|endpoint)[^"\']*)["\']', re.I),
    re.compile(r'["\'](https?://[^"\']*/(?:login|auth|oauth|token|signup|register|user)[^"\']*)["\']', re.I),
    re.compile(r'["\'](/[^"\']*/(?:login|auth|oauth|token|signup|register|user)[^"\']*)["\']', re.I),
    re.compile(r'["\'](https?://[^"\']*/(?:admin|dashboard|manage|console)[^"\']*)["\']', re.I),
    re.compile(r'["\'](/[^"\']*/(?:admin|dashboard|manage|console)[^"\']*)["\']', re.I),
    re.compile(r'fetch\(["\']([^"\']+)["\']', re.I),
    re.compile(r'axios\.(?:get|post|put|delete|patch)\(["\']([^"\']+)["\']', re.I),
    re.compile(r'\$\.(?:get|post|ajax)\(["\']([^"\']+)["\']', re.I),
    re.compile(r'XMLHttpRequest\(\)[^;]*["\']([^"\']+)["\']', re.I),
    re.compile(r'\.get\(["\']([^"\']+)["\']', re.I),
    re.compile(r'\.post\(["\']([^"\']+)["\']', re.I),
    re.compile(r'baseURL\s*[=:]\s*["\']([^"\']+)["\']', re.I),
    re.compile(r'apiUrl\s*[=:]\s*["\']([^"\']+)["\']', re.I),
    re.compile(r'BACKEND_URL\s*[=:]\s*["\']([^"\']+)["\']', re.I),
    re.compile(r'API_BASE\s*[=:]\s*["\']([^"\']+)["\']', re.I),
]

SPA_ROUTE_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r'path\s*:\s*["\']([^"\']+)["\']', re.I),
    re.compile(r'component\s*:\s*\(\)\s*=>\s*import\(["\']([^"\']+)["\']', re.I),
    re.compile(r'lazy\(\(\)\s*=>\s*import\(["\']([^"\']+)["\']', re.I),
    re.compile(r'["\'](?:\.\/chunks?|js\/)([^"\']+)["\']', re.I),
    re.compile(r'["\']sourceMappingURL=([^"\']+)["\']', re.I),
    re.compile(r'sourceMapURL\s*[=:]\s*["\']([^"\']+)["\']', re.I),
]

GQL_JS_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r'(?:query|mutation|subscription)\s+\w+\s*[\(\{]', re.I),
    re.compile(r'gql\s*`\s*((?:query|mutation|subscription)[^`]*)`', re.I),
    re.compile(r'(?:useQuery|useMutation|useSubscription)\(', re.I),
    re.compile(r'apollo\s*:', re.I),
]


class TechAwareDiscoverer:
    def __init__(self, technology_fingerprinter: TechnologyFingerprinter | None = None) -> None:
        self._fingerprinter = technology_fingerprinter or TechnologyFingerprinter()

    def get_discovery_paths(self, technologies: list[str]) -> dict[str, list[str]]:
        paths: dict[str, list[str]] = {}
        for tech in technologies:
            tl = tech.lower()
            tech_paths = TECH_DISCOVERY_PATHS.get(tl, [])
            if tech_paths:
                paths[tl] = tech_paths
        return paths

    def get_attack_vector_summary(self, technologies: list[str]) -> dict[str, list[str]]:
        summary: dict[str, list[str]] = {}
        for tech in technologies:
            tl = tech.lower()
            vectors = TECH_ATTACK_VECTORS.get(tl, [])
            if vectors:
                summary[tl] = vectors
        return summary

    def get_all_discovery_paths(self) -> list[str]:
        all_paths: set[str] = set()
        for paths in TECH_DISCOVERY_PATHS.values():
            all_paths.update(paths)
        return sorted(all_paths)

    def prioritize_targets(self, base_url: str, technologies: list[str]) -> list[dict[str, Any]]:
        targets: list[dict[str, Any]] = []
        seen: set[str] = set()

        for tech in technologies:
            tl = tech.lower()
            paths = TECH_DISCOVERY_PATHS.get(tl, [])
            vectors = TECH_ATTACK_VECTORS.get(tl, [])

            for path in paths:
                full_url = base_url.rstrip("/") + path
                if full_url not in seen:
                    seen.add(full_url)
                    targets.append({
                        "url": full_url,
                        "technology": tl,
                        "potential_vulnerabilities": list(vectors),
                        "priority": len(vectors),
                    })

        targets.sort(key=lambda x: x["priority"], reverse=True)
        return targets

    def classify_technology_risk(self, technologies: list[str]) -> dict[str, Any]:
        high_risk: list[str] = []
        medium_risk: list[str] = []

        for tech in technologies:
            tl = tech.lower()
            vectors = TECH_ATTACK_VECTORS.get(tl, [])
            if len(vectors) >= 4:
                high_risk.append(tech)
            elif len(vectors) >= 2:
                medium_risk.append(tech)

        return {
            "high_risk_technologies": high_risk,
            "medium_risk_technologies": medium_risk,
            "total_technologies": len(technologies),
            "unique_attack_vectors": len(set(
                v for t in technologies
                for v in TECH_ATTACK_VECTORS.get(t.lower(), [])
            )),
        }

    def discover_from_response(self, url: str, headers: dict[str, str],
                                cookies: dict[str, str] | None = None,
                                body: str = "", paths: list[str] | None = None) -> dict[str, Any]:
        techs = self._fingerprinter.fingerprint(
            url=url, headers=headers, cookies=cookies, body=body, paths=paths,
        )
        tech_names = [t["technology"] for t in techs if t["confidence"] >= 0.3]

        discovery_targets = self.prioritize_targets(url, tech_names)
        risk = self.classify_technology_risk(tech_names)
        vectors = self.get_attack_vector_summary(tech_names)

        return {
            "technologies": techs,
            "discovery_targets": discovery_targets,
            "risk_assessment": risk,
            "attack_vectors": vectors,
        }

    def discover_from_js_files(self, js_dir: str = "workspace/javascript") -> list[dict[str, Any]]:
        from pathlib import Path
        js_path = Path(js_dir)
        if not js_path.exists():
            return []
        endpoints: dict[str, dict[str, Any]] = {}
        routes: dict[str, dict[str, Any]] = {}
        gql_ops: dict[str, dict[str, Any]] = {}
        source_maps: list[str] = []

        for js_file in sorted(js_path.glob("*.js")):
            try:
                content = js_file.read_text(errors="ignore")
                for pattern in API_ENDPOINT_PATTERNS:
                    for match in pattern.finditer(content):
                        endpoint = match.group(1)
                        if len(endpoint) < 3:
                            continue
                        if endpoint not in endpoints:
                            endpoints[endpoint] = {
                                "url": endpoint,
                                "source": js_file.name,
                                "method": "inferred",
                                "count": 0,
                            }
                        endpoints[endpoint]["count"] += 1

                for pattern in SPA_ROUTE_PATTERNS:
                    for match in pattern.finditer(content):
                        route = match.group(1)
                        if len(route) < 2:
                            continue
                        if "sourceMappingURL" in pattern.pattern or "sourceMapURL" in pattern.pattern:
                            if route not in source_maps:
                                source_maps.append(route)
                        elif route not in routes:
                            routes[route] = {
                                "url": route,
                                "source": js_file.name,
                                "type": "route_or_chunk",
                                "count": 0,
                            }
                        if route in routes:
                            routes[route]["count"] += 1

                for pattern in GQL_JS_PATTERNS:
                    for match in pattern.finditer(content):
                        gql_text = match.group(1).strip() if match.lastindex and match.lastindex >= 1 else match.group(0)
                        if len(gql_text) < 10:
                            continue
                        key = gql_text[:80]
                        if key not in gql_ops:
                            gql_ops[key] = {
                                "operation": gql_text[:200],
                                "source": js_file.name,
                                "type": "graphql",
                                "count": 0,
                            }
                        gql_ops[key]["count"] += 1

            except Exception:
                continue

        sorted_endpoints = sorted(endpoints.values(), key=lambda x: x["count"], reverse=True)
        sorted_routes = sorted(routes.values(), key=lambda x: x["count"], reverse=True)
        sorted_gql = sorted(gql_ops.values(), key=lambda x: x["count"], reverse=True)

        result = sorted_endpoints[:100]
        result.extend(sorted_routes[:50])
        for gql in sorted_gql[:20]:
            result.append({
                "url": gql["operation"][:120],
                "source": gql["source"],
                "method": "graphql",
                "count": gql["count"],
            })
        if source_maps:
            logger.info("TechAware: found %d source map references", len(source_maps))

        return result

    def score_targets(self, targets: list[dict[str, Any]],
                      vuln_scores: dict[str, float] | None = None) -> list[dict[str, Any]]:
        if vuln_scores is None:
            vuln_scores = {a: 0.5 for a in ALL_ADAPTERS}
        scored: list[dict[str, Any]] = []
        for t in targets:
            vulns = t.get("potential_vulnerabilities", [])
            if vulns:
                avg_score = sum(vuln_scores.get(v, 0.5) for v in vulns) / len(vulns)
            else:
                avg_score = 0.5
            t["vuln_probability_score"] = round(avg_score, 2)
            t["composite_score"] = round(t.get("priority", 1) * avg_score, 2)
            scored.append(t)
        scored.sort(key=lambda x: x["composite_score"], reverse=True)
        return scored


