import pytest

from framework.adapters.tech_router import TechAwareDiscoverer, TechnologyFingerprinter
from framework.adapters.tech_router import TECH_DISCOVERY_PATHS, TECH_ATTACK_VECTORS


@pytest.fixture
def discoverer():
    return TechAwareDiscoverer()


@pytest.fixture
def fp_discoverer():
    fp = TechnologyFingerprinter()
    return TechAwareDiscoverer(fp)


class TestTechAwareDiscoverer:
    def test_get_discovery_paths_wordpress(self, discoverer):
        paths = discoverer.get_discovery_paths(["WordPress"])
        assert "wordpress" in paths
        assert "/wp-admin/" in paths["wordpress"]
        assert "/wp-json/" in paths["wordpress"]

    def test_get_discovery_paths_graphql(self, discoverer):
        paths = discoverer.get_discovery_paths(["GraphQL"])
        assert "graphql" in paths
        assert "/graphql" in paths["graphql"]

    def test_get_discovery_paths_multiple_techs(self, discoverer):
        paths = discoverer.get_discovery_paths(["WordPress", "PHP"])
        assert "wordpress" in paths
        assert "php" in paths

    def test_get_discovery_paths_unknown_tech(self, discoverer):
        paths = discoverer.get_discovery_paths(["UnknownTech"])
        assert paths == {}

    def test_get_attack_vector_summary_wordpress(self, discoverer):
        summary = discoverer.get_attack_vector_summary(["WordPress"])
        assert "wordpress" in summary
        assert "sqli" in summary["wordpress"]
        assert "xss" in summary["wordpress"]

    def test_get_attack_vector_summary_spring(self, discoverer):
        summary = discoverer.get_attack_vector_summary(["Spring"])
        assert "spring" in summary
        assert "ssti" in summary["spring"]
        assert "ssrf" in summary["spring"]

    def test_get_all_discovery_paths(self, discoverer):
        all_paths = discoverer.get_all_discovery_paths()
        assert len(all_paths) > 10
        assert "/wp-admin/" in all_paths
        assert "/graphql" in all_paths
        assert "/actuator/health" in all_paths

    def test_prioritize_targets_wordpress(self, discoverer):
        targets = discoverer.prioritize_targets("https://example.com", ["wordpress"])
        assert len(targets) > 0
        assert all(t["url"].startswith("https://example.com") for t in targets)
        assert "https://example.com/wp-admin/" in [t["url"] for t in targets]

    def test_prioritize_targets_priority_order(self, discoverer):
        targets = discoverer.prioritize_targets("https://example.com", ["PHP"])
        assert all("priority" in t for t in targets)
        assert all("potential_vulnerabilities" in t for t in targets)

    def test_prioritize_targets_no_duplicates(self, discoverer):
        targets = discoverer.prioritize_targets("https://example.com", ["wordpress", "php"])
        urls = [t["url"] for t in targets]
        assert len(urls) == len(set(urls))

    def test_classify_technology_risk_high(self, discoverer):
        risk = discoverer.classify_technology_risk(["WordPress", "PHP"])
        assert risk["high_risk_technologies"] is not None
        assert risk["total_technologies"] == 2

    def test_classify_technology_risk_empty(self, discoverer):
        risk = discoverer.classify_technology_risk([])
        assert risk["high_risk_technologies"] == []
        assert risk["total_technologies"] == 0

    def test_discover_from_response(self, discoverer):
        result = discoverer.discover_from_response(
            url="https://example.com/index.php",
            headers={"x-powered-by": "PHP/7.4", "server": "nginx"},
            cookies={"PHPSESSID": "abc"},
        )
        assert "technologies" in result
        assert "discovery_targets" in result
        assert "risk_assessment" in result
        assert "attack_vectors" in result
        assert len(result["technologies"]) > 0

    def test_discover_from_response_no_techs(self, discoverer):
        result = discoverer.discover_from_response(
            url="https://example.com/",
            headers={"server": "Unknown/1.0"},
        )
        assert result["technologies"] == []
        assert result["discovery_targets"] == []

    def test_paths_coverage(self):
        for tech, paths in TECH_DISCOVERY_PATHS.items():
            assert len(paths) >= 2, f"Tech {tech} has fewer than 2 discovery paths"
            for path in paths:
                assert path.startswith("/"), f"Path '{path}' for {tech} does not start with /"

    def test_attack_vectors_coverage(self):
        for tech, vectors in TECH_ATTACK_VECTORS.items():
            assert len(vectors) >= 1, f"Tech {tech} has no attack vectors"
            for v in vectors:
                assert v in ("sqli", "xss", "ssti", "ssrf", "lfi", "cmdi", "open_redirect"), \
                    f"Unknown vector '{v}' for {tech}"

    @pytest.mark.parametrize("tech,expected_path_count", [
        ("wordpress", 9),
        ("graphql", 8),
        ("spring", 13),
    ])
    def test_specific_tech_path_counts(self, discoverer, tech, expected_path_count):
        paths = discoverer.get_discovery_paths([tech])
        assert len(paths.get(tech, [])) == expected_path_count

    def test_fingerprinter_based_discovery(self, fp_discoverer):
        result = fp_discoverer.discover_from_response(
            url="https://example.com/wp-admin/",
            headers={"x-powered-by": "WordPress", "server": "nginx"},
            cookies={"wordpress_logged_in": "true"},
            paths=["/wp-admin"],
        )
        tech_names = [t["technology"] for t in result["technologies"]]
        assert "wordpress" in tech_names
        assert result["discovery_targets"] is not None

    def test_prioritize_targets_deduplication(self, discoverer):
        targets1 = discoverer.prioritize_targets("https://example.com", ["GraphQL", "Swagger"])
        targets2 = discoverer.prioritize_targets("https://example.com", ["GraphQL"])
        # When we add swagger, more paths should appear
        assert len(targets2) <= len(targets1)

    def test_risk_classification_all_empty(self, discoverer):
        risk = discoverer.classify_technology_risk(["Unknown1", "Unknown2"])
        assert risk["high_risk_technologies"] == []
        assert risk["medium_risk_technologies"] == []
        assert risk["total_technologies"] == 2
        assert risk["unique_attack_vectors"] == 0
