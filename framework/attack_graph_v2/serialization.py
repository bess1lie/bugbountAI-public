from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from framework.attack_graph_v2.models import EnhancedEdge, EnhancedNode, GraphVersion
from framework.paths import get_graphs_dir

logger = logging.getLogger(__name__)


class GraphVersioning:
    def __init__(self, versions_dir: str | Path | None = None):
        self._versions_dir = Path(versions_dir if versions_dir is not None else get_graphs_dir() / "versions")
        self._versions_dir.mkdir(parents=True, exist_ok=True)
        self._versions: list[GraphVersion] = []
        self._current_version: int = 0

    def create_version(
        self,
        nodes: dict[str, EnhancedNode],
        edges: list[EnhancedEdge],
        description: str = "",
    ) -> GraphVersion:
        self._current_version += 1
        version_id = f"v{self._current_version}"
        timestamp = datetime.now(timezone.utc).isoformat()

        version = GraphVersion(
            version_id=version_id,
            timestamp=timestamp,
            node_count=len(nodes),
            edge_count=len(edges),
            description=description,
        )

        self._versions.append(version)
        self._save_version(version, nodes, edges)

        logger.info("Created graph version %s with %d nodes and %d edges",
                    version_id, len(nodes), len(edges))

        return version

    def get_version(self, version_id: str) -> tuple[GraphVersion, dict[str, EnhancedNode], list[EnhancedEdge]] | None:
        version_file = self._versions_dir / f"{version_id}.json"
        if not version_file.exists():
            return None

        try:
            data = json.loads(version_file.read_text())
            version = GraphVersion.from_dict(data["version"])
            nodes = {n["node_id"]: EnhancedNode.from_dict(n) for n in data["nodes"]}
            edges = [EnhancedEdge.from_dict(e) for e in data["edges"]]
            return version, nodes, edges
        except Exception as e:
            logger.error("Failed to load version %s: %s", version_id, e)
            return None

    def list_versions(self) -> list[GraphVersion]:
        return list(self._versions)

    def get_latest_version(self) -> GraphVersion | None:
        if not self._versions:
            return None
        return self._versions[-1]

    def _save_version(
        self,
        version: GraphVersion,
        nodes: dict[str, EnhancedNode],
        edges: list[EnhancedEdge],
    ) -> None:
        version_file = self._versions_dir / f"{version.version_id}.json"
        data = {
            "version": version.to_dict(),
            "nodes": [node.to_dict() for node in nodes.values()],
            "edges": [edge.to_dict() for edge in edges],
        }
        version_file.write_text(json.dumps(data, indent=2, ensure_ascii=False))


class GraphSerializer:
    def serialize(
        self,
        nodes: dict[str, EnhancedNode],
        edges: list[EnhancedEdge],
    ) -> dict[str, Any]:
        return {
            "nodes": [node.to_dict() for node in nodes.values()],
            "edges": [edge.to_dict() for edge in edges],
            "metadata": {
                "node_count": len(nodes),
                "edge_count": len(edges),
                "serialized_at": datetime.now(timezone.utc).isoformat(),
            },
        }

    def deserialize(self, data: dict[str, Any]) -> tuple[dict[str, EnhancedNode], list[EnhancedEdge]]:
        nodes = {n["node_id"]: EnhancedNode.from_dict(n) for n in data.get("nodes", [])}
        edges = [EnhancedEdge.from_dict(e) for e in data.get("edges", [])]
        return nodes, edges

    def save_to_file(
        self,
        nodes: dict[str, EnhancedNode],
        edges: list[EnhancedEdge],
        file_path: str | Path,
    ) -> None:
        data = self.serialize(nodes, edges)
        Path(file_path).write_text(json.dumps(data, indent=2, ensure_ascii=False))

    def load_from_file(self, file_path: str | Path) -> tuple[dict[str, EnhancedNode], list[EnhancedEdge]]:
        data = json.loads(Path(file_path).read_text())
        return self.deserialize(data)

    def export_to_json(self, nodes: dict[str, EnhancedNode], edges: list[EnhancedEdge]) -> str:
        data = self.serialize(nodes, edges)
        return json.dumps(data, indent=2, ensure_ascii=False)

    def import_from_json(self, json_str: str) -> tuple[dict[str, EnhancedNode], list[EnhancedEdge]]:
        data = json.loads(json_str)
        return self.deserialize(data)


class GraphMetrics:
    def calculate_metrics(
        self,
        nodes: dict[str, EnhancedNode],
        edges: list[EnhancedEdge],
    ) -> dict[str, Any]:
        node_type_counts: dict[str, int] = {}
        for node in nodes.values():
            node_type = node.node_type.value
            node_type_counts[node_type] = node_type_counts.get(node_type, 0) + 1

        edge_type_counts: dict[str, int] = {}
        for edge in edges:
            edge_type = edge.edge_type.value
            edge_type_counts[edge_type] = edge_type_counts.get(edge_type, 0) + 1

        avg_confidence = (
            sum(node.confidence for node in nodes.values()) / len(nodes)
            if nodes else 0.0
        )

        return {
            "node_count": len(nodes),
            "edge_count": len(edges),
            "node_types": node_type_counts,
            "edge_types": edge_type_counts,
            "avg_confidence": round(avg_confidence, 4),
            "density": len(edges) / (len(nodes) * (len(nodes) - 1)) if len(nodes) > 1 else 0.0,
        }
