from unittest.mock import MagicMock
import pytest

from framework.adapters.tech_router import TechAwareVulnRouter, TechnologyFingerprinter, ALL_ADAPTERS, TECH_TO_VULN


@pytest.fixture
def empty_graph():
    g = MagicMock()
    g.get_technologies.return_value = {}
    g.nodes = {}
    return g


@pytest.fixture
def tech_graph():
    g = MagicMock()
    g.get_technologies.return_value = {
        "PHP": ["https://example.com/index.php"],
        "MySQL": ["https://example.com/index.php"],
        "Nginx": ["https://example.com/index.php"],
        "WordPress": ["https://example.com/"],
    }
    g.nodes = {
        "url:https://example.com/index.php": MagicMock(
            label="https://example.com/index.php",
            properties={"tech": ["PHP", "MySQL", "Nginx"]},
        ),
        "url:https://example.com/": MagicMock(
            label="https://example.com/",
            properties={"tech": ["WordPress"]},
        ),
    }
    return g


@pytest.fixture
def python_graph():
    g = MagicMock()
    g.get_technologies.return_value = {
        "Python": ["https://python-app.com/"],
        "Flask": ["https://python-app.com/"],
    }
    g.nodes = {
        "url:https://python-app.com/": MagicMock(
            label="https://python-app.com/",
            properties={"tech": ["Python", "Flask"]},
        ),
    }
    return g


class TestTechAwareVulnRouter:
    def test_empty_graph_returns_all_adapters(self, empty_graph):
        router = TechAwareVulnRouter(empty_graph)
        assert router.get_prioritized_adapters() == ALL_ADAPTERS

    def test_empty_graph_summary(self, empty_graph):
        router = TechAwareVulnRouter(empty_graph)
        assert router.get_technologies_summary() == "No technologies detected"

    def test_empty_graph_vuln_scores(self, empty_graph):
        router = TechAwareVulnRouter(empty_graph)
        scores = router.get_vulnerability_scores()
        assert all(s == 0.5 for s in scores.values())

    def test_php_mysql_nginx_prioritized(self, tech_graph):
        router = TechAwareVulnRouter(tech_graph)
        prioritized = router.get_prioritized_adapters()
        assert "sqli" in prioritized[:4]
        assert "lfi" in prioritized
        assert "xss" in prioritized[:4]
        assert all(a in prioritized for a in ALL_ADAPTERS)

    def test_technologies_summary(self, tech_graph):
        router = TechAwareVulnRouter(tech_graph)
        summary = router.get_technologies_summary()
        assert "PHP" in summary
        assert "MySQL" in summary
        assert "Nginx" in summary
        assert "WordPress" in summary

    def test_recommended_timeouts(self, tech_graph):
        router = TechAwareVulnRouter(tech_graph)
        timeouts = router.get_recommended_timeouts()
        assert timeouts["ssrf"] == 45
        assert timeouts["cmdi"] == 35
        assert timeouts["sqli"] == 30

    def test_high_value_targets(self, tech_graph):
        router = TechAwareVulnRouter(tech_graph)
        targets = router.get_high_value_targets(min_techs=2)
        assert "https://example.com/index.php" in targets
        assert "https://example.com/" not in targets

    def test_vulnerability_scores(self, tech_graph):
        router = TechAwareVulnRouter(tech_graph)
        scores = router.get_vulnerability_scores()
        assert "sqli" in scores
        assert "lfi" in scores
        assert scores["sqli"] > 0
        assert scores["lfi"] > 0

    def test_discovery_insights(self, tech_graph):
        router = TechAwareVulnRouter(tech_graph)
        insights = router.get_discovery_insights()
        assert len(insights) > 0

    def test_detailed_insights(self, tech_graph):
        router = TechAwareVulnRouter(tech_graph)
        insights = router.get_detailed_insights()
        assert len(insights) > 0
        assert all(i["type"] == "vulnerability_probability" for i in insights)
        assert all("vulnerability_type" in i for i in insights)

    def test_get_technologies(self, tech_graph):
        router = TechAwareVulnRouter(tech_graph)
        techs = router.get_technologies()
        assert "PHP" in techs
        assert "MySQL" in techs

    def test_get_url_technologies(self, tech_graph):
        router = TechAwareVulnRouter(tech_graph)
        url_techs = router.get_url_technologies()
        assert "https://example.com/index.php" in url_techs
        assert "php" in url_techs["https://example.com/index.php"]

    def test_get_relevant_urls(self, tech_graph):
        router = TechAwareVulnRouter(tech_graph)
        urls = router.get_relevant_urls("sqli")
        assert len(urls) > 0

    def test_get_relevant_urls_unknown_vuln(self, tech_graph):
        router = TechAwareVulnRouter(tech_graph)
        urls = router.get_relevant_urls("unknown_vuln")
        assert urls == []

    def test_python_flask_prioritized(self, python_graph):
        router = TechAwareVulnRouter(python_graph)
        prioritized = router.get_prioritized_adapters()
        assert "ssti" in prioritized[:3]
        assert "xss" in prioritized[:3]
        assert "ssrf" in prioritized[:4]

    def test_python_flask_insights(self, python_graph):
        router = TechAwareVulnRouter(python_graph)
        insights = router.get_discovery_insights()
        insight_texts = " ".join(insights)
        assert "High probability" in insight_texts

    @pytest.mark.parametrize("vuln_type,expected_techs", [
        ("sqli", ["mysql", "postgresql", "mssql", "wordpress", "django"]),
        ("ssti", ["flask", "jinja2", "java", "ruby", "python"]),
        ("lfi", ["php", "apache", "nginx", "iis", "java"]),
        ("ssrf", ["express", "nginx", "java", "python", "node.js"]),
    ])
    def test_tech_to_vuln_mapping(self, vuln_type, expected_techs):
        for tech in expected_techs:
            assert tech in TECH_TO_VULN, f"Missing tech '{tech}' in TECH_TO_VULN"
            assert vuln_type in TECH_TO_VULN[tech], f"'{vuln_type}' not in TECH_TO_VULN['{tech}']"

    def test_all_adapters_in_vuln_scores(self, tech_graph):
        router = TechAwareVulnRouter(tech_graph)
        scores = router.get_vulnerability_scores()
        for adapter in ALL_ADAPTERS:
            assert adapter in scores, f"Missing adapter '{adapter}' in scores"

    def test_fingerprinted_technologies(self, empty_graph):
        router = TechAwareVulnRouter(empty_graph)
        headers = {
            "server": "nginx/1.18.0",
            "x-powered-by": "PHP/7.4",
        }
        techs = router.get_fingerprinted_technologies(headers)
        assert "nginx" in techs
        assert "php" in techs

    def test_fingerprinted_no_match(self, empty_graph):
        router = TechAwareVulnRouter(empty_graph)
        headers = {"server": "unknown/1.0"}
        techs = router.get_fingerprinted_technologies(headers)
        assert techs == []


class TestTechnologyFingerprinter:
    def test_fingerprint_php(self):
        fp = TechnologyFingerprinter()
        result = fp.fingerprint(
            url="https://example.com/index.php",
            headers={"x-powered-by": "PHP/7.4"},
            cookies={"PHPSESSID": "abc123"},
        )
        techs = {r["technology"]: r["confidence"] for r in result}
        assert "php" in techs
        assert techs["php"] > 0.5

    def test_fingerprint_aspnet(self):
        fp = TechnologyFingerprinter()
        result = fp.fingerprint(
            url="https://example.com/login.aspx",
            headers={"x-powered-by": "ASP.NET"},
            cookies={},
        )
        techs = {r["technology"]: r["confidence"] for r in result}
        assert "asp.net" in techs

    def test_fingerprint_wordpress(self):
        fp = TechnologyFingerprinter()
        result = fp.fingerprint(
            url="https://example.com/wp-admin/",
            headers={"x-powered-by": "WordPress"},
            cookies={"wordpress_logged_in": "true"},
        )
        techs = {r["technology"]: r["confidence"] for r in result}
        assert "wordpress" in techs

    def test_fingerprint_java(self):
        fp = TechnologyFingerprinter()
        result = fp.fingerprint(
            url="https://example.com/app.jsp",
            headers={"server": "Apache Tomcat/9.0"},
            cookies={"JSESSIONID": "ABC123"},
        )
        techs = {r["technology"]: r["confidence"] for r in result}
        assert "java" in techs

    def test_fingerprint_nginx(self):
        fp = TechnologyFingerprinter()
        result = fp.fingerprint(
            url="https://example.com/",
            headers={"server": "nginx/1.20.0"},
        )
        techs = {r["technology"]: r["confidence"] for r in result}
        assert "nginx" in techs

    def test_fingerprint_django(self):
        fp = TechnologyFingerprinter()
        result = fp.fingerprint(
            url="https://example.com/admin/",
            headers={"server": "gunicorn/20.0"},
            cookies={"csrftoken": "abc123", "sessionid": "xyz789"},
        )
        techs = {r["technology"]: r["confidence"] for r in result}
        assert "django" in techs

    def test_fingerprint_graphql(self):
        fp = TechnologyFingerprinter()
        result = fp.fingerprint(
            url="https://api.example.com/graphql",
            headers={"content-type": "application/json"},
            paths=["/graphql"],
        )
        techs = {r["technology"]: r["confidence"] for r in result}
        assert "graphql" in techs

    def test_fingerprint_no_match(self):
        fp = TechnologyFingerprinter()
        result = fp.fingerprint(
            url="https://example.com/",
            headers={"server": "Unknown/1.0"},
        )
        assert result == []

    def test_get_signature_count(self):
        fp = TechnologyFingerprinter()
        assert fp.get_signature_count() >= 13

    def test_get_technologies_supported(self):
        fp = TechnologyFingerprinter()
        techs = fp.get_technologies_supported()
        assert "php" in techs
        assert "nginx" in techs
        assert "wordpress" in techs
        assert sorted(techs) == techs

    def test_fingerprint_flask(self):
        fp = TechnologyFingerprinter()
        result = fp.fingerprint(
            url="https://example.com/",
            headers={"server": "Werkzeug/2.0"},
            cookies={"session": "abc123"},
        )
        techs = {r["technology"]: r["confidence"] for r in result}
        assert "flask" in techs

    def test_fingerprint_cloudflare(self):
        fp = TechnologyFingerprinter()
        result = fp.fingerprint(
            url="https://example.com/",
            headers={"server": "cloudflare", "cf-ray": "abc-123"},
        )
        techs = {r["technology"]: r["confidence"] for r in result}
        assert "cloudflare" in techs

    def test_fingerprint_multiple_techs(self):
        fp = TechnologyFingerprinter()
        result = fp.fingerprint(
            url="https://example.com/index.php",
            headers={"server": "nginx/1.20", "x-powered-by": "PHP/7.4"},
            cookies={"PHPSESSID": "abc", "wordpress_": "test"},
            paths=["/wp-admin"],
        )
        techs = {r["technology"]: r["confidence"] for r in result}
        assert "php" in techs
        assert "nginx" in techs
        assert "wordpress" in techs

    def test_signatures_structure(self):
        fp = TechnologyFingerprinter()
        for tech, sigs in fp._signatures.items():
            for sig in sigs:
                assert "type" in sig
                assert "pattern" in sig
                assert sig["type"] in ("header", "extension", "cookie", "path")

    def test_fingerprint_express(self):
        fp = TechnologyFingerprinter()
        result = fp.fingerprint(
            url="https://example.com/",
            headers={"x-powered-by": "Express"},
        )
        techs = {r["technology"]: r["confidence"] for r in result}
        assert "express" in techs

    def test_fingerprint_swagger(self):
        fp = TechnologyFingerprinter()
        result = fp.fingerprint(
            url="https://example.com/swagger",
            headers={},
            paths=["/swagger"],
        )
        techs = {r["technology"]: r["confidence"] for r in result}
        assert "swagger" in techs

    def test_fingerprint_jenkins(self):
        fp = TechnologyFingerprinter()
        result = fp.fingerprint(
            url="https://jenkins.example.com/",
            headers={"x-jenkins": "2.0"},
            cookies={"jenkins": "abc"},
        )
        techs = {r["technology"]: r["confidence"] for r in result}
        assert "jenkins" in techs

    def test_fingerprint_iis(self):
        fp = TechnologyFingerprinter()
        result = fp.fingerprint(
            url="https://example.com/",
            headers={"server": "Microsoft-IIS/10.0"},
        )
        techs = {r["technology"]: r["confidence"] for r in result}
        assert "iis" in techs

    def test_empty_url(self):
        fp = TechnologyFingerprinter()
        result = fp.fingerprint(
            url="",
            headers={},
        )
        assert result == []
