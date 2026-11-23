from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from framework.pipeline import PipelineOrchestrator
from framework.attack_graph import AttackGraph, AttackGraphBuilder
from framework.execution_engine import ExecutionTask, ExecutionRecord
from framework.core.adapter_base import AdapterResult


@pytest.fixture
def graph_with_techs() -> AttackGraph:
    graph = AttackGraph()
    builder = AttackGraphBuilder()
    builder.from_httpx_result(graph, [{
        "url": "https://example.com",
        "host": "example.com",
        "status_code": 200,
        "tech": ["PHP", "WordPress", "nginx"],
        "title": "Test Site",
        "headers": {"server": "nginx", "x-powered-by": "PHP/7.4"},
        "content_type": "text/html",
    }])
    return graph


@pytest.fixture
def graph_without_techs() -> AttackGraph:
    graph = AttackGraph()
    graph.add_node(
        node_id="url:https://example.com",
        label="https://example.com",
        node_type="url",
        status_code=200,
    )
    return graph


class TestTechDiscoveryIntegration:
    def test_run_tech_discovery_with_techs(self, graph_with_techs: AttackGraph) -> None:
        pipe = MagicMock(spec=PipelineOrchestrator)
        pipe.attack_graph = graph_with_techs

        from framework.adapters.tech_router import TechAwareDiscoverer
        pipe.tech_discoverer = TechAwareDiscoverer()

        from framework.pipeline import PipelineOrchestrator as PO
        result = PO._run_tech_discovery(pipe)

        assert isinstance(result, list)
        assert len(result) > 0
        for entry in result:
            assert "technology" in entry
            assert "base_url" in entry
            assert "paths" in entry
            assert "path_count" in entry
            assert entry["path_count"] == len(entry["paths"])

    def test_run_tech_discovery_no_techs(self, graph_without_techs: AttackGraph) -> None:
        pipe = MagicMock(spec=PipelineOrchestrator)
        pipe.attack_graph = graph_without_techs
        pipe.tech_discoverer = None
        # With no technologies the pipeline falls back to JS endpoint discovery.
        pipe._discover_js_endpoints = MagicMock(return_value=[])

        from framework.pipeline import PipelineOrchestrator as PO
        result = PO._run_tech_discovery(pipe)
        assert result == []
        pipe._discover_js_endpoints.assert_called_once_with()

    def test_tech_discovery_creates_graph_nodes(self, graph_with_techs: AttackGraph) -> None:
        pipe = MagicMock(spec=PipelineOrchestrator)
        pipe.attack_graph = graph_with_techs
        pipe.notification_manager = None
        pipe.ee = MagicMock()
        pipe.graph_builder = AttackGraphBuilder()
        pipe._probe_discovery_endpoint = lambda url: None

        from framework.adapters.tech_router import TechAwareDiscoverer
        pipe.tech_discoverer = TechAwareDiscoverer()

        from framework.pipeline import PipelineOrchestrator as PO
        node_count_before = len(graph_with_techs.nodes)
        PO._run_tech_discovery(pipe)
        node_count_after = len(graph_with_techs.nodes)
        assert node_count_after > node_count_before

    def test_tech_discovery_creates_edges(self, graph_with_techs: AttackGraph) -> None:
        pipe = MagicMock(spec=PipelineOrchestrator)
        pipe.attack_graph = graph_with_techs
        pipe.notification_manager = None
        pipe.ee = MagicMock()
        pipe.graph_builder = AttackGraphBuilder()
        pipe._probe_discovery_endpoint = lambda url: None

        from framework.adapters.tech_router import TechAwareDiscoverer
        pipe.tech_discoverer = TechAwareDiscoverer()

        from framework.pipeline import PipelineOrchestrator as PO
        edge_count_before = len(graph_with_techs.edges)
        PO._run_tech_discovery(pipe)
        edge_count_after = len(graph_with_techs.edges)
        assert edge_count_after > edge_count_before

    def test_tech_discovery_wordpress_paths(self, graph_with_techs: AttackGraph) -> None:
        pipe = MagicMock(spec=PipelineOrchestrator)
        pipe.attack_graph = graph_with_techs
        pipe.notification_manager = None
        pipe.ee = MagicMock()
        pipe.graph_builder = AttackGraphBuilder()
        pipe._probe_discovery_endpoint = lambda url: None

        from framework.adapters.tech_router import TechAwareDiscoverer
        pipe.tech_discoverer = TechAwareDiscoverer()

        from framework.pipeline import PipelineOrchestrator as PO
        result = PO._run_tech_discovery(pipe)

        wp_entry = next((e for e in result if e["technology"].lower() == "wordpress"), None)
        assert wp_entry is not None
        assert any("/wp-admin/" in p for p in wp_entry["paths"])

    def test_tech_discovery_graphql_paths(self, graph_with_techs: AttackGraph) -> None:
        graph = AttackGraph()
        builder = AttackGraphBuilder()
        builder.from_httpx_result(graph, [{
            "url": "https://api.example.com",
            "host": "api.example.com",
            "status_code": 200,
            "tech": ["GraphQL"],
            "headers": {"content-type": "application/graphql"},
        }])

        pipe = MagicMock(spec=PipelineOrchestrator)
        pipe.attack_graph = graph
        pipe.notification_manager = None
        pipe.ee = MagicMock()
        pipe.graph_builder = AttackGraphBuilder()
        pipe._probe_discovery_endpoint = lambda url: None

        from framework.adapters.tech_router import TechAwareDiscoverer
        pipe.tech_discoverer = TechAwareDiscoverer()

        from framework.pipeline import PipelineOrchestrator as PO
        result = PO._run_tech_discovery(pipe)

        gql_entry = next((e for e in result if e["technology"].lower() == "graphql"), None)
        assert gql_entry is not None
        assert any("/graphql" in p for p in gql_entry["paths"])

    def test_tech_discovery_paths_have_correct_type(self, graph_with_techs: AttackGraph) -> None:
        pipe = MagicMock(spec=PipelineOrchestrator)
        pipe.attack_graph = graph_with_techs
        pipe.notification_manager = None
        pipe.ee = MagicMock()
        pipe.graph_builder = AttackGraphBuilder()
        pipe._probe_discovery_endpoint = lambda url: None

        from framework.adapters.tech_router import TechAwareDiscoverer
        pipe.tech_discoverer = TechAwareDiscoverer()

        from framework.pipeline import PipelineOrchestrator as PO
        PO._run_tech_discovery(pipe)

        for node in graph_with_techs.nodes.values():
            if node.node_type == "endpoint" and node.properties.get("discovered_by") == "tech_discovery":
                assert node.label.startswith("https://")
                assert node.properties.get("source_tech") is not None

    def test_tech_discovery_run_twice_no_duplicates(self, graph_with_techs: AttackGraph) -> None:
        pipe = MagicMock(spec=PipelineOrchestrator)
        pipe.attack_graph = graph_with_techs
        pipe.notification_manager = None
        pipe.ee = MagicMock()
        pipe.graph_builder = AttackGraphBuilder()
        pipe._probe_discovery_endpoint = lambda url: None

        from framework.adapters.tech_router import TechAwareDiscoverer
        pipe.tech_discoverer = TechAwareDiscoverer()

        from framework.pipeline import PipelineOrchestrator as PO
        PO._run_tech_discovery(pipe)
        node_count_first = len(graph_with_techs.nodes)

        PO._run_tech_discovery(pipe)
        node_count_second = len(graph_with_techs.nodes)

        assert node_count_second == node_count_first


class TestTechDiscoveryCLI:
    def test_discover_command_list_paths(self) -> None:
        from framework.cli.main import cmd_discover

        args = MagicMock()
        args.list = True
        args.technologies = None
        args.risk = False
        args.domain = ""

        result = cmd_discover(args, {})
        assert result == 0

    def test_discover_command_risk_for_php(self) -> None:
        from framework.cli.main import cmd_discover

        args = MagicMock()
        args.risk = True
        args.technologies = ["PHP"]
        args.list = False
        args.domain = ""

        result = cmd_discover(args, {})
        assert result == 0

    def test_discover_command_specific_tech(self) -> None:
        from framework.cli.main import cmd_discover

        args = MagicMock()
        args.list = False
        args.risk = False
        args.technologies = ["WordPress", "PHP"]
        args.domain = "example.com"

        result = cmd_discover(args, {})
        assert result == 0

    def test_discover_command_default(self) -> None:
        from framework.cli.main import cmd_discover

        args = MagicMock()
        args.list = False
        args.risk = False
        args.technologies = None
        args.domain = ""

        result = cmd_discover(args, {})
        assert result == 0


class TestEndpointProbing:
    def test_probe_discovery_endpoint_creates_url_node(self, graph_with_techs: AttackGraph) -> None:
        pipe = MagicMock(spec=PipelineOrchestrator)
        pipe.attack_graph = graph_with_techs
        pipe.graph_builder = AttackGraphBuilder()
        pipe.ee = MagicMock()

        probe_data = [{
            "url": "https://example.com/wp-admin/",
            "host": "example.com",
            "status_code": 200,
            "tech": ["WordPress"],
        }]
        record = ExecutionRecord(
            task=ExecutionTask(capability_id="http_probing", target="https://example.com/wp-admin/"),
            result=AdapterResult(success=True, data=probe_data),
            adapter_name="httpx",
            run_id="test_001",
            timestamp="2025-01-01T00:00:00",
        )
        pipe.ee.execute.return_value = record

        url_before = len(pipe.attack_graph.get_urls())
        from framework.pipeline import PipelineOrchestrator as PO
        PO._probe_discovery_endpoint(pipe, "https://example.com/wp-admin/")
        url_after = len(pipe.attack_graph.get_urls())

        assert url_after > url_before
        url_node = pipe.attack_graph.get_node("url:https://example.com/wp-admin/")
        assert url_node is not None
        assert url_node.node_type == "url"

    def test_probe_discovery_endpoint_no_data_no_url_node(self, graph_with_techs: AttackGraph) -> None:
        pipe = MagicMock(spec=PipelineOrchestrator)
        pipe.attack_graph = graph_with_techs
        pipe.graph_builder = AttackGraphBuilder()
        pipe.ee = MagicMock()

        record = ExecutionRecord(
            task=ExecutionTask(capability_id="http_probing", target="https://example.com/nonexistent"),
            result=AdapterResult(success=True, data=[]),
            adapter_name="httpx",
            run_id="test_002",
            timestamp="2025-01-01T00:00:00",
        )
        pipe.ee.execute.return_value = record

        url_before = len(pipe.attack_graph.get_urls())
        from framework.pipeline import PipelineOrchestrator as PO
        PO._probe_discovery_endpoint(pipe, "https://example.com/nonexistent")
        url_after = len(pipe.attack_graph.get_urls())

        assert url_after == url_before

    def test_probe_discovery_endpoint_exception_does_not_crash(self, graph_with_techs: AttackGraph) -> None:
        pipe = MagicMock(spec=PipelineOrchestrator)
        pipe.attack_graph = graph_with_techs
        pipe.graph_builder = AttackGraphBuilder()
        pipe.ee = MagicMock()
        pipe.ee.execute.side_effect = Exception("connection error")

        from framework.pipeline import PipelineOrchestrator as PO
        PO._probe_discovery_endpoint(pipe, "https://example.com/wp-admin/")

        assert pipe.attack_graph.get_node("url:https://example.com/wp-admin/") is None

    def test_discovery_creates_url_node_visible_to_vuln_tests(self, graph_with_techs: AttackGraph) -> None:
        from framework.pipeline import PipelineOrchestrator as PO
        pipe = MagicMock(spec=PO)
        pipe.attack_graph = graph_with_techs
        pipe.graph_builder = AttackGraphBuilder()
        pipe.notification_manager = None
        pipe.ee = MagicMock()
        pipe._probe_discovery_endpoint = lambda url: PO._probe_discovery_endpoint(pipe, url)

        from framework.adapters.tech_router import TechAwareDiscoverer
        pipe.tech_discoverer = TechAwareDiscoverer()

        probe_data = [{
            "url": "https://example.com/wp-admin/",
            "host": "example.com",
            "status_code": 200,
            "tech": ["WordPress"],
        }]
        record = ExecutionRecord(
            task=ExecutionTask(capability_id="http_probing", target="https://example.com/wp-admin/"),
            result=AdapterResult(success=True, data=probe_data),
            adapter_name="httpx",
            run_id="test_003",
            timestamp="2025-01-01T00:00:00",
        )
        pipe.ee.execute.return_value = record

        PO._run_tech_discovery(pipe)

        urls = pipe.attack_graph.get_urls()
        urls_with_status = [
            u for u in urls
            if u.properties.get("status_code") and u.properties["status_code"] < 500
        ]
        wp_admin_urls = [u.label for u in urls_with_status if "wp-admin" in u.label]
        assert len(wp_admin_urls) > 0
