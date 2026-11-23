from __future__ import annotations

import logging

from framework.attack_graph_v2.models import EnhancedEdge, EnhancedNode

logger = logging.getLogger(__name__)


class ConfidencePropagator:
    def __init__(self, decay_factor: float = 0.1, max_iterations: int = 10):
        self._decay_factor = decay_factor
        self._max_iterations = max_iterations

    def propagate(
        self,
        nodes: dict[str, EnhancedNode],
        edges: list[EnhancedEdge],
    ) -> dict[str, EnhancedNode]:
        if not nodes or not edges:
            return nodes

        updated_nodes = {nid: self._copy_node(node) for nid, node in nodes.items()}

        for _ in range(self._max_iterations):
            changed = False

            for edge in edges:
                source = updated_nodes.get(edge.source_id)
                target = updated_nodes.get(edge.target_id)

                if not source or not target:
                    continue

                propagated_confidence = source.confidence * edge.confidence * (1.0 - self._decay_factor)

                if propagated_confidence > target.confidence:
                    target.confidence = min(propagated_confidence, 1.0)
                    changed = True

            if not changed:
                break

        return updated_nodes

    def propagate_from_source(
        self,
        source_id: str,
        nodes: dict[str, EnhancedNode],
        edges: list[EnhancedEdge],
    ) -> dict[str, EnhancedNode]:
        if source_id not in nodes:
            return nodes

        adjacency = self._build_adjacency(edges)
        updated_nodes = {nid: self._copy_node(node) for nid, node in nodes.items()}

        visited: set[str] = set()
        queue: list[str] = [source_id]

        while queue:
            current_id = queue.pop(0)
            if current_id in visited:
                continue

            visited.add(current_id)
            current_node = updated_nodes[current_id]

            for neighbor_id in adjacency.get(current_id, []):
                if neighbor_id in visited:
                    continue

                edge = self._find_edge(edges, current_id, neighbor_id)
                if not edge:
                    continue

                neighbor = updated_nodes[neighbor_id]
                propagated = current_node.confidence * edge.confidence * (1.0 - self._decay_factor)

                if propagated > neighbor.confidence:
                    neighbor.confidence = min(propagated, 1.0)

                queue.append(neighbor_id)

        return updated_nodes

    def _build_adjacency(self, edges: list[EnhancedEdge]) -> dict[str, list[str]]:
        adjacency: dict[str, list[str]] = {}
        for edge in edges:
            if edge.source_id not in adjacency:
                adjacency[edge.source_id] = []
            adjacency[edge.source_id].append(edge.target_id)
        return adjacency

    def _find_edge(self, edges: list[EnhancedEdge], source_id: str, target_id: str) -> EnhancedEdge | None:
        for edge in edges:
            if edge.source_id == source_id and edge.target_id == target_id:
                return edge
        return None

    def _copy_node(self, node: EnhancedNode) -> EnhancedNode:
        return EnhancedNode(
            node_id=node.node_id,
            label=node.label,
            node_type=node.node_type,
            confidence=node.confidence,
            properties=dict(node.properties),
            metadata=dict(node.metadata),
            created_at=node.created_at,
            updated_at=node.updated_at,
        )

    def set_decay_factor(self, decay_factor: float) -> None:
        self._decay_factor = max(0.0, min(1.0, decay_factor))

    def set_max_iterations(self, max_iterations: int) -> None:
        self._max_iterations = max(1, max_iterations)
