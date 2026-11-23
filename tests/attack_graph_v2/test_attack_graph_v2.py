from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from framework.attack_graph_v2 import (
    ConfidencePropagator,
    EdgeType,
    EnhancedEdge,
    EnhancedNode,
    GraphMetrics,
    GraphPruner,
    GraphSerializer,
    GraphTraversal,
    GraphVersioning,
    NodeType,
    SubgraphExtractor,
)


@pytest.fixture
def sample_nodes():
    return {
        "node1": EnhancedNode(node_id="node1", label="Node 1", node_type=NodeType.DOMAIN, confidence=0.9),
        "node2": EnhancedNode(node_id="node2", label="Node 2", node_type=NodeType.SUBDOMAIN, confidence=0.7),
        "node3": EnhancedNode(node_id="node3", label="Node 3", node_type=NodeType.URL, confidence=0.5),
        "node4": EnhancedNode(node_id="node4", label="Node 4", node_type=NodeType.ENDPOINT, confidence=0.3),
    }


@pytest.fixture
def sample_edges():
    return [
        EnhancedEdge(source_id="node1", target_id="node2", edge_type=EdgeType.DNS_RECORD, confidence=0.9),
        EnhancedEdge(source_id="node2", target_id="node3", edge_type=EdgeType.SERVES, confidence=0.8),
        EnhancedEdge(source_id="node3", target_id="node4", edge_type=EdgeType.CONTAINS, confidence=0.7),
    ]


class TestGraphTraversal:
    def test_bfs(self, sample_nodes, sample_edges) -> None:
        traversal = GraphTraversal(sample_nodes, sample_edges)
        result = traversal.bfs("node1")
        assert len(result) == 4
        assert result[0] == "node1"

    def test_bfs_with_max_depth(self, sample_nodes, sample_edges) -> None:
        traversal = GraphTraversal(sample_nodes, sample_edges)
        result = traversal.bfs("node1", max_depth=1)
        assert len(result) == 2

    def test_dfs(self, sample_nodes, sample_edges) -> None:
        traversal = GraphTraversal(sample_nodes, sample_edges)
        result = traversal.dfs("node1")
        assert len(result) == 4

    def test_find_shortest_path(self, sample_nodes, sample_edges) -> None:
        traversal = GraphTraversal(sample_nodes, sample_edges)
        path = traversal.find_shortest_path("node1", "node4")
        assert len(path) == 4
        assert path[0] == "node1"
        assert path[-1] == "node4"

    def test_get_neighbors(self, sample_nodes, sample_edges) -> None:
        traversal = GraphTraversal(sample_nodes, sample_edges)
        neighbors = traversal.get_neighbors("node1")
        assert len(neighbors) == 1
        assert neighbors[0].node_id == "node2"

    def test_get_nodes_by_type(self, sample_nodes, sample_edges) -> None:
        traversal = GraphTraversal(sample_nodes, sample_edges)
        domains = traversal.get_nodes_by_type(NodeType.DOMAIN)
        assert len(domains) == 1


class TestConfidencePropagator:
    def test_propagate(self, sample_nodes, sample_edges) -> None:
        propagator = ConfidencePropagator()
        updated = propagator.propagate(sample_nodes, sample_edges)
        assert len(updated) == 4

    def test_propagate_from_source(self, sample_nodes, sample_edges) -> None:
        propagator = ConfidencePropagator()
        updated = propagator.propagate_from_source("node1", sample_nodes, sample_edges)
        assert len(updated) == 4


class TestGraphPruner:
    def test_prune_low_confidence(self, sample_nodes, sample_edges) -> None:
        pruner = GraphPruner(min_confidence=0.5)
        pruned_nodes, pruned_edges = pruner.prune_low_confidence(sample_nodes, sample_edges)
        assert len(pruned_nodes) == 3

    def test_prune_isolated_nodes(self) -> None:
        nodes = {
            "n1": EnhancedNode(node_id="n1", label="N1", node_type=NodeType.DOMAIN),
            "n2": EnhancedNode(node_id="n2", label="N2", node_type=NodeType.DOMAIN),
        }
        edges = [
            EnhancedEdge(source_id="n1", target_id="n2", edge_type=EdgeType.RELATED_TO),
        ]
        pruner = GraphPruner()
        pruned_nodes, pruned_edges = pruner.prune_isolated_nodes(nodes, edges)
        assert len(pruned_nodes) == 2


class TestSubgraphExtractor:
    def test_extract_subgraph(self, sample_nodes, sample_edges) -> None:
        extractor = SubgraphExtractor()
        sub_nodes, sub_edges = extractor.extract_subgraph({"node1", "node2"}, sample_nodes, sample_edges)
        assert len(sub_nodes) == 2
        assert len(sub_edges) == 1

    def test_extract_neighborhood(self, sample_nodes, sample_edges) -> None:
        extractor = SubgraphExtractor()
        sub_nodes, sub_edges = extractor.extract_neighborhood("node1", sample_nodes, sample_edges, radius=1)
        assert len(sub_nodes) == 2

    def test_extract_by_node_type(self, sample_nodes, sample_edges) -> None:
        extractor = SubgraphExtractor()
        sub_nodes, sub_edges = extractor.extract_by_node_type(NodeType.DOMAIN, sample_nodes, sample_edges)
        assert len(sub_nodes) == 1


class TestGraphVersioning:
    def test_create_version(self, sample_nodes, sample_edges) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            versioning = GraphVersioning(versions_dir=tmpdir)
            version = versioning.create_version(sample_nodes, sample_edges, description="Test version")
            assert version.version_id == "v1"
            assert version.node_count == 4

    def test_get_version(self, sample_nodes, sample_edges) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            versioning = GraphVersioning(versions_dir=tmpdir)
            versioning.create_version(sample_nodes, sample_edges)
            result = versioning.get_version("v1")
            assert result is not None
            version, nodes, edges = result
            assert version.version_id == "v1"
            assert len(nodes) == 4

    def test_list_versions(self, sample_nodes, sample_edges) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            versioning = GraphVersioning(versions_dir=tmpdir)
            versioning.create_version(sample_nodes, sample_edges)
            versioning.create_version(sample_nodes, sample_edges)
            versions = versioning.list_versions()
            assert len(versions) == 2


class TestGraphSerializer:
    def test_serialize_deserialize(self, sample_nodes, sample_edges) -> None:
        serializer = GraphSerializer()
        data = serializer.serialize(sample_nodes, sample_edges)
        nodes, edges = serializer.deserialize(data)
        assert len(nodes) == 4
        assert len(edges) == 3

    def test_save_load_file(self, sample_nodes, sample_edges) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            file_path = Path(tmpdir) / "graph.json"
            serializer = GraphSerializer()
            serializer.save_to_file(sample_nodes, sample_edges, file_path)
            nodes, edges = serializer.load_from_file(file_path)
            assert len(nodes) == 4
            assert len(edges) == 3


class TestGraphMetrics:
    def test_calculate_metrics(self, sample_nodes, sample_edges) -> None:
        metrics = GraphMetrics()
        result = metrics.calculate_metrics(sample_nodes, sample_edges)
        assert result["node_count"] == 4
        assert result["edge_count"] == 3
        assert "node_types" in result
        assert "edge_types" in result
        assert "avg_confidence" in result
