from __future__ import annotations

import logging
from collections import deque

from framework.attack_graph_v2.models import EnhancedEdge, EnhancedNode, NodeType

logger = logging.getLogger(__name__)


class GraphTraversal:
    def __init__(self, nodes: dict[str, EnhancedNode], edges: list[EnhancedEdge]):
        self._nodes = nodes
        self._edges = edges
        self._adjacency: dict[str, list[str]] = self._build_adjacency()

    def _build_adjacency(self) -> dict[str, list[str]]:
        adjacency: dict[str, list[str]] = {node_id: [] for node_id in self._nodes}
        for edge in self._edges:
            if edge.source_id in adjacency:
                adjacency[edge.source_id].append(edge.target_id)
        return adjacency

    def bfs(self, start_id: str, max_depth: int | None = None) -> list[str]:
        if start_id not in self._nodes:
            return []

        visited: set[str] = set()
        queue: deque[tuple[str, int]] = deque([(start_id, 0)])
        result: list[str] = []

        while queue:
            current_id, depth = queue.popleft()

            if current_id in visited:
                continue

            if max_depth is not None and depth > max_depth:
                continue

            visited.add(current_id)
            result.append(current_id)

            for neighbor_id in self._adjacency.get(current_id, []):
                if neighbor_id not in visited:
                    queue.append((neighbor_id, depth + 1))

        return result

    def dfs(self, start_id: str, max_depth: int | None = None) -> list[str]:
        if start_id not in self._nodes:
            return []

        visited: set[str] = set()
        result: list[str] = []

        def _dfs_helper(node_id: str, depth: int) -> None:
            if node_id in visited:
                return
            if max_depth is not None and depth > max_depth:
                return

            visited.add(node_id)
            result.append(node_id)

            for neighbor_id in self._adjacency.get(node_id, []):
                _dfs_helper(neighbor_id, depth + 1)

        _dfs_helper(start_id, 0)
        return result

    def find_shortest_path(self, start_id: str, end_id: str) -> list[str]:
        if start_id not in self._nodes or end_id not in self._nodes:
            return []

        if start_id == end_id:
            return [start_id]

        visited: set[str] = set()
        queue: deque[tuple[str, list[str]]] = deque([(start_id, [start_id])])

        while queue:
            current_id, path = queue.popleft()

            if current_id in visited:
                continue

            visited.add(current_id)

            if current_id == end_id:
                return path

            for neighbor_id in self._adjacency.get(current_id, []):
                if neighbor_id not in visited:
                    queue.append((neighbor_id, path + [neighbor_id]))

        return []

    def find_all_paths(self, start_id: str, end_id: str, max_length: int = 10) -> list[list[str]]:
        if start_id not in self._nodes or end_id not in self._nodes:
            return []

        paths: list[list[str]] = []

        def _find_paths_helper(current_id: str, path: list[str]) -> None:
            if len(path) > max_length:
                return

            if current_id == end_id:
                paths.append(path[:])
                return

            for neighbor_id in self._adjacency.get(current_id, []):
                if neighbor_id not in path:
                    path.append(neighbor_id)
                    _find_paths_helper(neighbor_id, path)
                    path.pop()

        _find_paths_helper(start_id, [start_id])
        return paths

    def get_reachable_nodes(self, start_id: str) -> set[str]:
        return set(self.bfs(start_id))

    def get_nodes_by_type(self, node_type: NodeType) -> list[EnhancedNode]:
        return [node for node in self._nodes.values() if node.node_type == node_type]

    def get_neighbors(self, node_id: str) -> list[EnhancedNode]:
        if node_id not in self._nodes:
            return []

        neighbor_ids = self._adjacency.get(node_id, [])
        return [self._nodes[nid] for nid in neighbor_ids if nid in self._nodes]

    def get_incoming_edges(self, node_id: str) -> list[EnhancedEdge]:
        return [edge for edge in self._edges if edge.target_id == node_id]

    def get_outgoing_edges(self, node_id: str) -> list[EnhancedEdge]:
        return [edge for edge in self._edges if edge.source_id == node_id]
