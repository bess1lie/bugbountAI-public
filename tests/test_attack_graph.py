from __future__ import annotations

from framework.attack_graph import AttackGraph, AttackGraphBuilder


def test_empty_graph():
    g = AttackGraph()
    assert g.summary()["nodes"] == 0
    assert g.summary()["edges"] == 0


def test_add_node():
    g = AttackGraph()
    g.add_node("domain:example.com", "example.com", "domain")
    assert g.summary()["nodes"] == 1
    assert g.summary()["by_type"]["domain"] == 1


def test_add_edge():
    g = AttackGraph()
    g.add_node("domain:x", "x", "domain")
    g.add_node("subdomain:y", "y", "subdomain")
    g.add_edge("domain:x", "subdomain:y", "dns_record")
    assert g.summary()["edges"] == 1


def test_get_subdomains():
    g = AttackGraph()
    g.add_node("domain:example.com", "example.com", "domain")
    g.add_node("subdomain:a.example.com", "a.example.com", "subdomain", domain="example.com")
    g.add_node("subdomain:b.example.com", "b.example.com", "subdomain", domain="example.com")
    subs = g.get_subdomains("example.com")
    assert len(subs) == 2


def test_get_technologies():
    g = AttackGraph()
    g.add_node("url:http://a.com", "http://a.com", "url", tech=["nginx", "php"])
    g.add_node("url:http://b.com", "http://b.com", "url", tech=["nginx"])
    techs = g.get_technologies()
    assert "nginx" in techs
    assert "php" in techs
    assert len(techs["nginx"]) == 2


def test_build_graph_from_results():
    graph = AttackGraph()
    builder = AttackGraphBuilder()

    builder.from_subfinder_result(graph, [
        {"host": "sub.example.com", "source": "chaos"},
        {"host": "mail.example.com", "source": "crtsh"},
    ], "example.com")

    assert graph.summary()["nodes"] == 3
    assert graph.summary()["edges"] == 2

    builder.from_dnsx_result(graph, [
        {"host": "sub.example.com", "a": ["1.2.3.4"]},
        {"host": "mail.example.com", "a": ["5.6.7.8"]},
    ])
    assert graph.summary()["nodes"] == 5
    assert graph.summary()["edges"] == 4


def test_builder_httpx():
    graph = AttackGraph()
    builder = AttackGraphBuilder()
    builder.from_subfinder_result(graph, [{"host": "sub.example.com"}], "example.com")
    builder.from_httpx_result(graph, [
        {
            "url": "https://sub.example.com",
            "host": "sub.example.com",
            "status_code": 200,
            "title": "Admin Panel",
            "tech": ["nginx"],
            "webserver": "nginx/1.18",
        },
    ])
    urls = graph.get_urls()
    assert len(urls) == 1
    assert urls[0].properties["title"] == "Admin Panel"
    assert urls[0].properties["tech"] == ["nginx"]


def test_remove_node_midchain():
    g = AttackGraph()
    g.add_node("A", "A", "url")
    g.add_node("B", "B", "url")
    g.add_node("C", "C", "url")
    g.add_edge("A", "B", "links_to")
    g.add_edge("B", "C", "links_to")
    assert g.validate() == []

    removed = g.remove_node("B")
    assert g.nodes.keys() == {"A", "C"}
    assert len(g.edges) == 0
    assert g.validate() == []
    assert removed == 2


def test_validate_strict_detects_self_loop():
    g = AttackGraph()
    g.add_node("loop", "loop", "theory")
    g.add_edge("loop", "loop", "self_referential")
    assert g.validate() == []
    assert len(g.validate(strict=True)) == 1


def test_remove_node_noop():
    g = AttackGraph()
    assert g.remove_node("DOES_NOT_EXIST") == 0
