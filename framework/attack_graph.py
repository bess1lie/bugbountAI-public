from __future__ import annotations

import json
import logging
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from framework.paths import get_artifacts_dir

logger = logging.getLogger(__name__)


@dataclass
class AttackNode:
    id: str
    label: str
    node_type: str
    properties: dict[str, Any] = field(default_factory=dict)
    confidence: float = 1.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "label": self.label,
            "node_type": self.node_type,
            "properties": self.properties,
            "confidence": self.confidence,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AttackNode:
        return cls(
            id=data["id"],
            label=data["label"],
            node_type=data["node_type"],
            properties=data.get("properties", {}),
            confidence=data.get("confidence", 1.0),
        )


@dataclass
class AttackEdge:
    source_id: str
    target_id: str
    edge_type: str
    properties: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "target_id": self.target_id,
            "edge_type": self.edge_type,
            "properties": self.properties,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AttackEdge:
        return cls(
            source_id=data["source_id"],
            target_id=data["target_id"],
            edge_type=data["edge_type"],
            properties=data.get("properties", {}),
        )


class AttackGraph:
    def __init__(self, max_nodes: int = 10000, max_edges: int = 50000):
        self.nodes: dict[str, AttackNode] = {}
        self.edges: list[AttackEdge] = []
        self.max_nodes = max_nodes
        self.max_edges = max_edges
        self._version: int = 0
        self._created_at: str = datetime.now(timezone.utc).isoformat()
        self._updated_at: str = self._created_at

    def add_node(self, node_id: str, label: str, node_type: str, **props: Any) -> AttackNode:
        confidence = props.pop("confidence", 1.0)
        if node_id not in self.nodes:
            if len(self.nodes) >= self.max_nodes:
                removed = self.prune(min_confidence=0.0, max_nodes=self.max_nodes // 2)
                logger.warning("AttackGraph add_node pruned %d nodes (hit max_nodes=%d)", removed, self.max_nodes)
            self.nodes[node_id] = AttackNode(
                id=node_id, label=label, node_type=node_type,
                properties=props, confidence=confidence,
            )
        else:
            self.nodes[node_id].properties.update(props)
            self.nodes[node_id].confidence = max(self.nodes[node_id].confidence, confidence)
        self._bump_version()
        return self.nodes[node_id]

    def add_edge(self, source_id: str, target_id: str, edge_type: str, **props: Any) -> AttackEdge:
        if source_id not in self.nodes:
            raise ValueError(f"add_edge: source_id '{source_id}' not in graph")
        if target_id not in self.nodes:
            raise ValueError(f"add_edge: target_id '{target_id}' not in graph")
        if len(self.edges) >= self.max_edges:
            self.edges = self.edges[-self.max_edges // 2:]
            logger.warning("AttackGraph add_edge truncated to %d edges (hit max_edges=%d)", len(self.edges), self.max_edges)
        edge = AttackEdge(source_id=source_id, target_id=target_id, edge_type=edge_type, properties=props)
        self.edges.append(edge)
        self._bump_version()
        return edge

    def get_node(self, node_id: str) -> AttackNode | None:
        return self.nodes.get(node_id)

    def get_subdomains(self, domain: str) -> list[AttackNode]:
        return [
            n for n in self.nodes.values()
            if n.node_type == "subdomain"
            and n.label.endswith(f".{domain}")
        ]

    def get_urls(self) -> list[AttackNode]:
        return [n for n in self.nodes.values() if n.node_type in ("url", "endpoint")]

    def get_technologies(self) -> dict[str, list[str]]:
        tech_map: dict[str, list[str]] = {}
        for n in self.nodes.values():
            techs = n.properties.get("tech", [])
            if isinstance(techs, list) and techs:
                for t in techs:
                    tech_map.setdefault(t, []).append(n.label)
        return tech_map

    def get_nodes_by_type(self, node_type: str) -> list[AttackNode]:
        return [n for n in self.nodes.values() if n.node_type == node_type]

    def get_edges_from(self, node_id: str) -> list[AttackEdge]:
        return [e for e in self.edges if e.source_id == node_id]

    def get_edges_to(self, node_id: str) -> list[AttackEdge]:
        return [e for e in self.edges if e.target_id == node_id]

    def get_neighbors(self, node_id: str) -> list[AttackNode]:
        neighbor_ids: set[str] = set()
        for e in self.edges:
            if e.source_id == node_id:
                neighbor_ids.add(e.target_id)
            elif e.target_id == node_id:
                neighbor_ids.add(e.source_id)
        return [self.nodes[nid] for nid in neighbor_ids if nid in self.nodes]

    def propagate_confidence(self, decay: float = 0.1, max_iterations: int = 3) -> None:
        for _ in range(max_iterations):
            changed = False
            for edge in self.edges:
                source = self.nodes.get(edge.source_id)
                target = self.nodes.get(edge.target_id)
                if source and target:
                    propagated = source.confidence * (1.0 - decay)
                    if propagated > target.confidence:
                        target.confidence = propagated
                        changed = True
            if not changed:
                break

    def shortest_path(self, from_id: str, to_id: str) -> list[str]:
        if from_id not in self.nodes or to_id not in self.nodes:
            return []
        visited: set[str] = set()
        queue: deque[tuple[str, list[str]]] = deque()
        queue.append((from_id, [from_id]))
        visited.add(from_id)
        while queue:
            current, path = queue.popleft()
            if current == to_id:
                return path
            for edge in self.edges:
                next_id = None
                if edge.source_id == current:
                    next_id = edge.target_id
                elif edge.target_id == current:
                    next_id = edge.source_id
                if next_id and next_id not in visited:
                    visited.add(next_id)
                    queue.append((next_id, path + [next_id]))
        return []

    def extract_subgraph(self, node_ids: set[str]) -> AttackGraph:
        sub = AttackGraph()
        for nid in node_ids:
            if nid in self.nodes:
                node = self.nodes[nid]
                sub.add_node(node.id, node.label, node.node_type, confidence=node.confidence, **node.properties)
        for edge in self.edges:
            if edge.source_id in node_ids and edge.target_id in node_ids:
                sub.add_edge(edge.source_id, edge.target_id, edge.edge_type, **edge.properties)
        return sub

    def prune(self, min_confidence: float = 0.1, max_nodes: int = 10000) -> int:
        before = len(self.nodes)
        to_remove: set[str] = set()
        for nid, node in self.nodes.items():
            if node.confidence < min_confidence:
                to_remove.add(nid)
        if len(self.nodes) - len(to_remove) > max_nodes:
            sorted_nodes = sorted(self.nodes.items(), key=lambda x: x[1].confidence, reverse=True)
            keep = {nid for nid, _ in sorted_nodes[:max_nodes]}
            to_remove = set(self.nodes.keys()) - keep
        for nid in to_remove:
            del self.nodes[nid]
        self.edges = [
            e for e in self.edges
            if e.source_id not in to_remove and e.target_id not in to_remove
        ]
        removed = before - len(self.nodes)
        if removed:
            self._bump_version()
        return removed

    def remove_node(self, node_id: str) -> int:
        """Remove a node and all edges connected to it. Complexity O(E)."""
        node = self.nodes.pop(node_id, None)
        if node is None:
            return 0
        removed_edges = self.remove_edge(source_id=node_id) + self.remove_edge(target_id=node_id)
        self._bump_version()
        return removed_edges

    def remove_edge(self, source_id: str = "", target_id: str = "", edge_type: str | None = None) -> int:
        before = len(self.edges)
        keep = []
        for e in self.edges:
            match_src = not source_id or e.source_id == source_id
            match_tgt = not target_id or e.target_id == target_id
            match_type = edge_type is None or e.edge_type == edge_type
            if not (match_src and match_tgt and match_type):
                keep.append(e)
        self.edges = keep
        removed = before - len(self.edges)
        if removed:
            self._bump_version()
        return removed

    def clear(self) -> None:
        self.nodes.clear()
        self.edges.clear()
        self._bump_version()

    def validate(self, strict: bool = False) -> list[str]:
        errors: list[str] = []
        if len(self.nodes) > self.max_nodes:
            errors.append(f"node count {len(self.nodes)} exceeds max_nodes={self.max_nodes}")
        if len(self.edges) > self.max_edges:
            errors.append(f"edge count {len(self.edges)} exceeds max_edges={self.max_edges}")
        node_ids = set(self.nodes.keys())
        seen = set()
        for nid in self.nodes:
            if not nid:
                errors.append("node_id is empty string")
            if nid in seen:
                errors.append(f"duplicate node_id: {nid}")
            seen.add(nid)
            node = self.nodes[nid]
            if not node.label:
                errors.append(f"node {nid}: label is empty")
            if not node.node_type:
                errors.append(f"node {nid}: node_type is empty")
            if not isinstance(node.confidence, (int, float)):
                errors.append(f"node {nid}: confidence is not numeric: {type(node.confidence)}")
            elif not (0 <= node.confidence <= 1):
                errors.append(f"node {nid}: confidence out of range: {node.confidence}")
            if strict and node.node_type == "url" and not node.label.startswith("http"):
                errors.append(f"node {nid}: label '{node.label}' does not look like a URL")
        seen_edges = set()
        for i, e in enumerate(self.edges):
            if e.source_id not in node_ids:
                errors.append(f"edge[{i}]: source '{e.source_id}' not in graph")
            if e.target_id not in node_ids:
                errors.append(f"edge[{i}]: target '{e.target_id}' not in graph")
            if not e.edge_type:
                errors.append(f"edge[{i}]: edge_type is empty")
            key = (e.source_id, e.target_id, e.edge_type)
            if key in seen_edges:
                errors.append(f"edge[{i}]: duplicate edge {key}")
            seen_edges.add(key)
            if strict and e.source_id == e.target_id:
                errors.append(f"edge[{i}]: self-loop {key}")
        return errors

    def summary(self) -> dict[str, Any]:
        types: dict[str, int] = {}
        for n in self.nodes.values():
            types[n.node_type] = types.get(n.node_type, 0) + 1
        return {
            "nodes": len(self.nodes),
            "edges": len(self.edges),
            "by_type": types,
            "version": self._version,
            "avg_confidence": (
                sum(n.confidence for n in self.nodes.values()) / len(self.nodes)
                if self.nodes else 0.0
            ),
        }

    def rich_summary(self, max_samples: int = 30) -> dict[str, Any]:
        base = self.summary()
        endpoints = []
        technologies = []
        params = []
        for n in self.nodes.values():
            if n.node_type == "endpoint" and n.label and len(endpoints) < max_samples:
                endpoints.append(n.label)
            elif n.node_type == "technology" and n.label and len(technologies) < 20:
                technologies.append(n.label)
            elif n.node_type == "parameter" and n.label and len(params) < 20:
                params.append(n.label)
        base["sample_endpoints"] = endpoints
        base["technologies"] = technologies
        base["parameters"] = params
        return base

    @property
    def object_types(self) -> dict[str, int]:
        tracked = {"url", "endpoint", "api", "graphql_endpoint", "graphql_query",
                   "graphql_mutation", "technology", "authentication", "authorization",
                   "evidence", "risk", "parameter"}
        return {t: len(self.get_nodes_by_type(t)) for t in tracked}

    def find_workflow_chains(self, start_type: str, end_type: str,
                             max_chains: int = 10) -> list[list[str]]:
        starts = self.get_nodes_by_type(start_type)[:5]
        ends = self.get_nodes_by_type(end_type)[:5]
        chains: list[list[str]] = []
        for s in starts:
            for e in ends:
                if s.id == e.id:
                    continue
                path = self.shortest_path(s.id, e.id)
                if path and len(path) >= 2:
                    chains.append(path)
                    if len(chains) >= max_chains:
                        return chains
        return chains

    def metrics(self) -> dict[str, Any]:
        node_types = self.get_nodes_by_type
        return {
            "total_nodes": len(self.nodes),
            "total_edges": len(self.edges),
            "node_types": {t: len(node_types(t)) for t in {
                "domain", "subdomain", "ip", "url", "endpoint",
                "technology", "header", "cookie", "request", "response",
                "evidence", "authentication", "authorization", "parameter",
                "javascript", "api", "graphql_endpoint", "graphql_query",
                "graphql_mutation", "gql_risk_finding", "risk", "screenshot",
            }},
            "version": self._version,
            "avg_confidence": round(
                sum(n.confidence for n in self.nodes.values()) / len(self.nodes), 4
            ) if self.nodes else 0.0,
            "density": round(
                len(self.edges) / (len(self.nodes) * (len(self.nodes) - 1)) * 2
                if len(self.nodes) > 1 else 0.0, 6
            ),
        }

    def serialize(self) -> dict[str, Any]:
        return {
            "version": self._version,
            "created_at": self._created_at,
            "updated_at": self._updated_at,
            "nodes": {nid: n.to_dict() for nid, n in self.nodes.items()},
            "edges": [e.to_dict() for e in self.edges],
        }

    def deserialize(self, data: dict[str, Any]) -> None:
        self.nodes.clear()
        self.edges.clear()
        for nid, ndata in data.get("nodes", {}).items():
            self.nodes[nid] = AttackNode.from_dict(ndata)
        for edata in data.get("edges", []):
            self.edges.append(AttackEdge.from_dict(edata))
        self._version = data.get("version", 0)
        self._created_at = data.get("created_at", datetime.now(timezone.utc).isoformat())
        self._updated_at = data.get("updated_at", self._created_at)

    def export_json(self, file_path: str | Path) -> None:
        fpath = Path(file_path)
        fpath.parent.mkdir(parents=True, exist_ok=True)
        fpath.write_text(json.dumps(self.serialize(), indent=2, ensure_ascii=False))

    def import_json(self, file_path: str | Path) -> None:
        fpath = Path(file_path)
        if fpath.exists():
            self.deserialize(json.loads(fpath.read_text()))

    def _bump_version(self) -> None:
        self._version += 1
        self._updated_at = datetime.now(timezone.utc).isoformat()


class AttackGraphBuilder:
    def __init__(self, artifacts_dir: str | Path | None = None):
        self.artifacts_dir = Path(artifacts_dir if artifacts_dir is not None else get_artifacts_dir())

    def from_subfinder_result(self, graph: AttackGraph, data: list[dict[str, Any]], domain: str) -> None:
        graph.add_node(
            node_id=f"domain:{domain}",
            label=domain,
            node_type="domain",
            domain=domain,
        )
        for entry in data:
            host = entry.get("host", "")
            if not host:
                continue
            source = entry.get("source", "unknown")
            graph.add_node(
                node_id=f"subdomain:{host}",
                label=host,
                node_type="subdomain",
                domain=domain,
                host=host,
                source=source,
                ips=entry.get("ips", []),
            )
            graph.add_edge(
                source_id=f"domain:{domain}",
                target_id=f"subdomain:{host}",
                edge_type="dns_record",
            )

    def from_dnsx_result(self, graph: AttackGraph, data: list[dict[str, Any]]) -> None:
        for entry in data:
            host = entry.get("host", "")
            a_records = entry.get("a", [])
            if not host:
                continue
            graph.add_node(
                node_id=f"subdomain:{host}",
                label=host,
                node_type="subdomain",
                host=host,
            )
            ips = a_records if isinstance(a_records, list) else [a_records]
            for ip in ips:
                if not ip:
                    continue
                graph.add_node(
                    node_id=f"ip:{ip}",
                    label=ip,
                    node_type="ip",
                    ip=ip,
                )
                graph.add_edge(
                    source_id=f"subdomain:{host}",
                    target_id=f"ip:{ip}",
                    edge_type="resolves_to",
                )

    def from_httpx_result(self, graph: AttackGraph, data: list[dict[str, Any]]) -> None:
        for entry in data:
            url = entry.get("url", "")
            host = entry.get("host", "")
            if not url:
                continue
            tech_list = entry.get("tech", []) or []
            headers = entry.get("headers", {}) or {}
            cookies = self._extract_cookies(entry)
            graph.add_node(
                node_id=f"url:{url}",
                label=url,
                node_type="url",
                host=host,
                status_code=entry.get("status_code"),
                title=entry.get("title"),
                tech=tech_list,
                webserver=entry.get("webserver"),
                content_type=entry.get("content_type"),
                content_length=entry.get("content_length"),
            )
            for tech_name in tech_list:
                tech_id = f"tech:{tech_name}"
                graph.add_node(node_id=tech_id, label=tech_name, node_type="technology", name=tech_name)
                graph.add_edge(source_id=f"url:{url}", target_id=tech_id, edge_type="uses")
            for header_name, header_value in headers.items():
                header_id = f"header:{url}:{header_name}"
                graph.add_node(
                    node_id=header_id, label=f"{header_name}: {header_value}",
                    node_type="header", name=header_name, value=header_value,
                )
                graph.add_edge(source_id=f"url:{url}", target_id=header_id, edge_type="has_header")
            for cookie in cookies:
                cookie_id = f"cookie:{url}:{cookie.get('name', 'unknown')}"
                graph.add_node(
                    node_id=cookie_id, label=f"Cookie: {cookie.get('name', 'unknown')}",
                    node_type="cookie", **cookie,
                )
                graph.add_edge(source_id=f"url:{url}", target_id=cookie_id, edge_type="sets_cookie")
            if host:
                # HTTP artifacts may reference hosts discovered outside subfinder.
                # Keep the graph consistent by creating a minimal subdomain node
                # before linking the URL to it.
                graph.add_node(
                    node_id=f"subdomain:{host}",
                    label=host,
                    node_type="subdomain",
                    host=host,
                )
                graph.add_edge(
                    source_id=f"subdomain:{host}",
                    target_id=f"url:{url}",
                    edge_type="serves",
                )

    def from_katana_result(self, graph: AttackGraph, data: list[dict[str, Any]]) -> None:
        for entry in data:
            endpoint = entry.get("endpoint", "")
            if not endpoint:
                continue
            host = entry.get("host", "") or entry.get("request-response", {}).get("host", "")
            graph.add_node(
                node_id=f"endpoint:{endpoint}",
                label=endpoint,
                node_type="endpoint",
                host=host,
                status_code=entry.get("status_code"),
                content_type=entry.get("content_type"),
                method=entry.get("method"),
            )
            if host:
                graph.add_node(
                    node_id=f"subdomain:{host}",
                    label=host,
                    node_type="subdomain",
                    host=host,
                )
                graph.add_edge(
                    source_id=f"subdomain:{host}",
                    target_id=f"endpoint:{endpoint}",
                    edge_type="contains",
                )

    def from_gql_schema(self, graph: AttackGraph, domain: str, parsed_schema: Any,
                         risk_findings: list[Any] | None = None) -> None:

        gql_node_id = f"graphql:{domain}"
        graph.add_node(node_id=gql_node_id, label=f"GraphQL@{domain}", node_type="graphql_endpoint",
                       domain=domain, queries_count=len(parsed_schema.queries),
                       mutations_count=len(parsed_schema.mutations))

        for q in parsed_schema.queries:
            op_id = f"gql_query:{domain}/{q.name}"
            graph.add_node(node_id=op_id, label=f"query {q.name}", node_type="graphql_query",
                           domain=domain, args=[a.name for a in q.args],
                           return_type=q.return_type.name if q.return_type else None)
            graph.add_edge(source_id=gql_node_id, target_id=op_id, edge_type="exposes_query")
            for arg in q.args:
                param_id = f"gql_param:{domain}/{q.name}/{arg.name}"
                graph.add_node(
                    node_id=param_id, label=f"param {arg.name}",
                    node_type="parameter", param_name=arg.name,
                    param_type=arg.type.name if arg.type else "unknown",
                )
                graph.add_edge(source_id=op_id, target_id=param_id, edge_type="has_parameter")

        for m in parsed_schema.mutations:
            op_id = f"gql_mutation:{domain}/{m.name}"
            graph.add_node(node_id=op_id, label=f"mutation {m.name}", node_type="graphql_mutation",
                           domain=domain, args=[a.name for a in m.args],
                           return_type=m.return_type.name if m.return_type else None)
            graph.add_edge(source_id=gql_node_id, target_id=op_id, edge_type="exposes_mutation")

        if risk_findings:
            for rf in risk_findings:
                finding_id = f"gql_risk:{domain}/{rf.operation_type}_{rf.operation_name}"
                graph.add_node(node_id=finding_id, label=f"{rf.severity}: {rf.operation_name}",
                               node_type="gql_risk_finding",
                               severity=rf.severity, category=rf.category, detail=rf.detail)
                risk_id = f"risk:{domain}/{rf.operation_type}_{rf.operation_name}"
                graph.add_node(node_id=risk_id, label=f"Risk: {rf.severity}",
                               node_type="risk", severity=rf.severity, category=rf.category)
                graph.add_edge(source_id=finding_id, target_id=risk_id, edge_type="classified_as")
                graph.add_edge(source_id=gql_node_id, target_id=finding_id, edge_type="has_risk")

    def add_technology_node(self, graph: AttackGraph, name: str, url: str,
                             category: str = "", version: str = "",
                             confidence: float = 1.0) -> None:
        tech_id = f"tech:{name}:{url}"
        graph.add_node(
            node_id=tech_id, label=name,
            node_type="technology", confidence=confidence,
            name=name, category=category, version=version, url=url,
        )
        url_id = f"url:{url}"
        if url_id in graph.nodes:
            graph.add_edge(source_id=url_id, target_id=tech_id, edge_type="uses")

    def add_request_response(self, graph: AttackGraph, request_id: str, request_data: dict[str, Any],
                               response_data: dict[str, Any], url: str) -> None:
        req_node_id = f"request:{request_id}"
        graph.add_node(
            node_id=req_node_id, label=f"Request {request_data.get('method', 'GET')} {url}",
            node_type="request",
            method=request_data.get("method", "GET"),
            path=request_data.get("path", url),
            headers=request_data.get("headers", {}),
            body=request_data.get("body", ""),
            timestamp=request_data.get("timestamp", ""),
        )
        resp_node_id = f"response:{request_id}"
        graph.add_node(
            node_id=resp_node_id, label=f"Response {response_data.get('status_code', 0)}",
            node_type="response",
            status_code=response_data.get("status_code"),
            headers=response_data.get("headers", {}),
            body=response_data.get("body", ""),
            content_type=response_data.get("content_type", ""),
            content_length=response_data.get("content_length", 0),
            timestamp=response_data.get("timestamp", ""),
        )
        graph.add_edge(source_id=req_node_id, target_id=resp_node_id, edge_type="yields")
        url_id = f"url:{url}"
        if url_id in graph.nodes:
            graph.add_edge(source_id=f"url:{url}", target_id=req_node_id, edge_type="issued_request")

    def add_evidence(self, graph: AttackGraph, evidence_id: str, evidence_type: str,
                      content: str, source: str, confidence: float = 1.0,
                      target_node_id: str | None = None) -> None:
        ev_node_id = f"evidence:{evidence_id}"
        graph.add_node(
            node_id=ev_node_id, label=f"Evidence: {evidence_type}",
            node_type="evidence", confidence=confidence,
            evidence_type=evidence_type, content=content, source=source,
        )
        if target_node_id and target_node_id in graph.nodes:
            graph.add_edge(source_id=target_node_id, target_id=ev_node_id, edge_type="has_evidence")

    def add_screenshot(self, graph: AttackGraph, screenshot_id: str, url: str,
                         file_path: str, confidence: float = 1.0) -> None:
        ss_id = f"screenshot:{screenshot_id}"
        graph.add_node(
            node_id=ss_id, label=f"Screenshot: {url}",
            node_type="screenshot", confidence=confidence,
            url=url, file_path=file_path,
        )
        url_id = f"url:{url}"
        if url_id in graph.nodes:
            graph.add_edge(source_id=url_id, target_id=ss_id, edge_type="has_screenshot")

    def add_auth_info(self, graph: AttackGraph, auth_id: str, auth_type: str,
                       target_url: str, details: dict[str, Any] | None = None) -> None:
        auth_node_id = f"auth:{auth_id}"
        graph.add_node(
            node_id=auth_node_id, label=f"Auth: {auth_type}",
            node_type="authentication",
            auth_type=auth_type, details=details or {},
        )
        url_id = f"url:{target_url}"
        if url_id in graph.nodes:
            graph.add_edge(source_id=url_id, target_id=auth_node_id, edge_type="requires_auth")

    def add_authorization_info(self, graph: AttackGraph, authz_id: str,
                                 target_url: str, roles: list[str] | None = None) -> None:
        authz_node_id = f"authorization:{authz_id}"
        graph.add_node(
            node_id=authz_node_id, label=f"Authorization: {', '.join(roles or ['unknown'])}",
            node_type="authorization",
            roles=roles or [],
        )
        url_id = f"url:{target_url}"
        if url_id in graph.nodes:
            graph.add_edge(source_id=url_id, target_id=authz_node_id, edge_type="has_authorization")

    def add_api_endpoint(self, graph: AttackGraph, endpoint: str, method: str,
                          host: str, content_type: str | None = None) -> None:
        api_id = f"api:{method}:{endpoint}"
        graph.add_node(
            node_id=api_id, label=f"{method} {endpoint}",
            node_type="api",
            method=method, endpoint=endpoint, host=host,
            content_type=content_type,
        )
        host_id = f"subdomain:{host}"
        if host_id in graph.nodes:
            graph.add_edge(source_id=host_id, target_id=api_id, edge_type="exposes_api")
        elif host:
            url_id = f"url:{host}"
            if url_id in graph.nodes:
                graph.add_edge(source_id=url_id, target_id=api_id, edge_type="exposes_api")

    def add_parameter(self, graph: AttackGraph, endpoint_id: str,
                       param_name: str, param_type: str, param_location: str,
                       source: str, confidence: float = 0.5) -> None:
        param_id = f"parameter:{endpoint_id}:{param_name}"
        graph.add_node(
            node_id=param_id, label=param_name,
            node_type="parameter", confidence=confidence,
            name=param_name, type=param_type, location=param_location,
            source=source,
        )
        if endpoint_id in graph.nodes:
            graph.add_edge(source_id=endpoint_id, target_id=param_id, edge_type="has_parameter")

    def build(self, domain: str) -> AttackGraph:
        return AttackGraph()

    @staticmethod
    def _extract_cookies(entry: dict[str, Any]) -> list[dict[str, Any]]:
        raw = entry.get("cookies", {})
        if isinstance(raw, list):
            return raw
        if isinstance(raw, dict):
            return [{"name": k, "value": v} for k, v in raw.items()]
        return []
