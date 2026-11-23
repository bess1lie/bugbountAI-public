from __future__ import annotations

from framework.adapters.manifests import list_manifests, load_manifest, get_capabilities


class TestManifests:
    def test_load_subfinder(self):
        m = load_manifest("subfinder")
        assert m["id"] == "subfinder"
        assert m["capability"] == "subdomain_enumeration"

    def test_load_dnsx(self):
        m = load_manifest("dnsx")
        assert m["id"] == "dnsx"
        assert m["capability"] == "dns_resolution"

    def test_load_httpx(self):
        m = load_manifest("httpx")
        assert m["id"] == "httpx"
        assert m["capability"] == "http_probing"

    def test_load_katana(self):
        m = load_manifest("katana")
        assert m["id"] == "katana"
        assert m["capability"] == "content_discovery"

    def test_load_ffuf(self):
        m = load_manifest("ffuf")
        assert m["id"] == "ffuf"
        assert m["capability"] == "path_enumeration"

    def test_load_nuclei(self):
        m = load_manifest("nuclei")
        assert m["id"] == "nuclei"
        assert m["capability"] == "vulnerability_scanning"

    def test_load_gqlhunter(self):
        m = load_manifest("gqlhunter")
        assert m["id"] == "gqlhunter"
        assert m["capability"] == "graphql_enumeration"

    def test_missing_manifest(self):
        try:
            load_manifest("nonexistent")
            assert False, "Expected FileNotFoundError"
        except FileNotFoundError:
            pass

    def test_list_manifests(self):
        manifests = list_manifests()
        assert len(manifests) == 15
        ids = [m["id"] for m in manifests]
        assert "subfinder" in ids
        assert "nuclei" in ids
        assert "sqli" in ids
        assert "xss" in ids
        assert "ssti" in ids
        assert "open_redirect" in ids

    def test_get_capabilities(self):
        caps = get_capabilities()
        assert "subdomain_enumeration" in caps
        assert "path_enumeration" in caps
        assert len(caps) >= 9

    def test_manifest_schema(self):
        required_keys = {"id", "capability", "tool_name", "description", "requirements",
                         "health_check", "default_timeout", "retry_policy", "inputs",
                         "outputs", "artifacts", "cost", "limitations", "autonomous_always"}
        for manifest in list_manifests():
            missing = required_keys - set(manifest.keys())
            assert not missing, f"{manifest['id']} missing keys: {missing}"
