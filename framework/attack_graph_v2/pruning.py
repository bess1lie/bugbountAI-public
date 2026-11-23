from __future__ import annotations

import logging

from framework.attack_graph_v2.models import EnhancedEdge, EnhancedNode, NodeType

logger = logging.getLogger(__name__)


class GraphPruner:
    def __init__(self, min_confidence: float = 0.1):
        self._min_confidence = min_confidence

    def prune_low_confidence(
        self,
        nodes: dict[str, EnhancedNode],
        edges: list[EnhancedEdge],
    ) -> tuple[dict[str, EnhancedNode], list[EnhancedEdge]]:
        pruned_nodes = {
            nid: node for nid, node in nodes.items()
            if node.confidence >= self._min_confidence
        }

        pruned_edges = [
            edge for edge in edges
            if edge.source_id in pruned_nodes and edge.target_id in pruned_nodes
        ]

        return pruned_nodes, pruned_edges

    def prune_isolated_nodes(
        self,
        nodes: dict[str, EnhancedNode],
        edges: list[EnhancedEdge],
    ) -> tuple[dict[str, EnhancedNode], list[EnhancedEdge]]:
        connected_node_ids: set[str] = set()
        for edge in edges:
            connected_node_ids.add(edge.source_id)
            connected_node_ids.add(edge.target_id)

        pruned_nodes = {
            nid: node for nid, node in nodes.items()
            if nid in connected_node_ids
        }

        return pruned_nodes, edges

    def prune_by_node_type(
        self,
        nodes: dict[str, EnhancedNode],
        edges: list[EnhancedEdge],
        excluded_types: set[NodeType],
    ) -> tuple[dict[str, EnhancedNode], list[EnhancedEdge]]:
        pruned_nodes = {
            nid: node for nid, node in nodes.items()
            if node.node_type not in excluded_types
        }

        pruned_edges = [
            edge for edge in edges
            if edge.source_id in pruned_nodes and edge.target_id in pruned_nodes
        ]

        return pruned_nodes, pruned_edges

    def set_min_confidence(self, min_confidence: float) -> None:
        self._min_confidence = max(0.0, min(1.0, min_confidence))


class SubgraphExtractor:
    def extract_subgraph(
        self,
        node_ids: set[str],
        nodes: dict[str, EnhancedNode],
        edges: list[EnhancedEdge],
    ) -> tuple[dict[str, EnhancedNode], list[EnhancedEdge]]:
        subgraph_nodes = {
            nid: nodes[nid] for nid in node_ids
            if nid in nodes
        }

        subgraph_edges = [
            edge for edge in edges
            if edge.source_id in subgraph_nodes and edge.target_id in subgraph_nodes
        ]

        return subgraph_nodes, subgraph_edges

    def extract_neighborhood(
        self,
        center_id: str,
        nodes: dict[str, EnhancedNode],
        edges: list[EnhancedEdge],
        radius: int = 2,
    ) -> tuple[dict[str, EnhancedNode], list[EnhancedEdge]]:
        if center_id not in nodes:
            return {}, []

        adjacency = self._build_adjacency(edges)
        neighborhood: set[str] = {center_id}
        current_level: set[str] = {center_id}

        for _ in range(radius):
            next_level: set[str] = set()
            for node_id in current_level:
                for neighbor_id in adjacency.get(node_id, []):
                    if neighbor_id not in neighborhood:
                        neighborhood.add(neighbor_id)
                        next_level.add(neighbor_id)
            current_level = next_level

        return self.extract_subgraph(neighborhood, nodes, edges)

    def extract_by_node_type(
        self,
        node_type: NodeType,
        nodes: dict[str, EnhancedNode],
        edges: list[EnhancedEdge],
    ) -> tuple[dict[str, EnhancedNode], list[EnhancedEdge]]:
        matching_nodes = {
            nid: node for nid, node in nodes.items()
            if node.node_type == node_type
        }

        matching_edges = [
            edge for edge in edges
            if edge.source_id in matching_nodes or edge.target_id in matching_nodes
        ]

        return matching_nodes, matching_edges

    def extract_path(
        self,
        path: list[str],
        nodes: dict[str, EnhancedNode],
        edges: list[EnhancedEdge],
    ) -> tuple[dict[str, EnhancedNode], list[EnhancedEdge]]:
        path_nodes = {nid: nodes[nid] for nid in path if nid in nodes}

        path_edges = []
        for i in range(len(path) - 1):
            source_id = path[i]
            target_id = path[i + 1]
            for edge in edges:
                if edge.source_id == source_id and edge.target_id == target_id:
                    path_edges.append(edge)
                    break

        return path_nodes, path_edges

    def _build_adjacency(self, edges: list[EnhancedEdge]) -> dict[str, list[str]]:
        adjacency: dict[str, list[str]] = {}
        for edge in edges:
            if edge.source_id not in adjacency:
                adjacency[edge.source_id] = []
            adjacency[edge.source_id].append(edge.target_id)
        return adjacency
