from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class NodeType(str, Enum):
    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    IP = "ip"
    URL = "url"
    ENDPOINT = "endpoint"
    TECHNOLOGY = "technology"
    PARAMETER = "parameter"
    HEADER = "header"
    COOKIE = "cookie"
    REQUEST = "request"
    RESPONSE = "response"
    EVIDENCE = "evidence"
    AUTHENTICATION = "authentication"
    AUTHORIZATION = "authorization"
    RISK = "risk"
    JAVASCRIPT = "javascript"
    API = "api"
    GRAPHQL_SCHEMA = "graphql_schema"
    GRAPHQL_QUERY = "graphql_query"
    GRAPHQL_MUTATION = "graphql_mutation"
    CYCLE_MARKER = "cycle_marker"


class EdgeType(str, Enum):
    DNS_RECORD = "dns_record"
    RESOLVES_TO = "resolves_to"
    SERVES = "serves"
    CONTAINS = "contains"
    EXPOSES_QUERY = "exposes_query"
    EXPOSES_MUTATION = "exposes_mutation"
    HAS_RISK = "has_risk"
    USES_TECHNOLOGY = "uses_technology"
    HAS_PARAMETER = "has_parameter"
    HAS_HEADER = "has_header"
    HAS_COOKIE = "has_cookie"
    SENDS_REQUEST = "sends_request"
    RECEIVES_RESPONSE = "receives_response"
    HAS_EVIDENCE = "has_evidence"
    REQUIRES_AUTH = "requires_auth"
    REQUIRES_AUTHZ = "requires_authz"
    EXECUTES_JS = "executes_js"
    CALLS_API = "calls_api"
    RELATED_TO = "related_to"


@dataclass
class EnhancedNode:
    node_id: str
    label: str
    node_type: NodeType
    confidence: float = 1.0
    properties: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)
    created_at: str = ""
    updated_at: str = ""

    def __post_init__(self) -> None:
        if not self.created_at:
            self.created_at = datetime.now(timezone.utc).isoformat()
        if not self.updated_at:
            self.updated_at = self.created_at

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id": self.node_id,
            "label": self.label,
            "node_type": self.node_type.value,
            "confidence": self.confidence,
            "properties": self.properties,
            "metadata": self.metadata,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EnhancedNode:
        return cls(
            node_id=data["node_id"],
            label=data["label"],
            node_type=NodeType(data["node_type"]),
            confidence=data.get("confidence", 1.0),
            properties=data.get("properties", {}),
            metadata=data.get("metadata", {}),
            created_at=data.get("created_at", ""),
            updated_at=data.get("updated_at", ""),
        )


@dataclass
class EnhancedEdge:
    source_id: str
    target_id: str
    edge_type: EdgeType
    confidence: float = 1.0
    properties: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "target_id": self.target_id,
            "edge_type": self.edge_type.value,
            "confidence": self.confidence,
            "properties": self.properties,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EnhancedEdge:
        return cls(
            source_id=data["source_id"],
            target_id=data["target_id"],
            edge_type=EdgeType(data["edge_type"]),
            confidence=data.get("confidence", 1.0),
            properties=data.get("properties", {}),
            metadata=data.get("metadata", {}),
        )


@dataclass
class GraphVersion:
    version_id: str
    timestamp: str
    node_count: int
    edge_count: int
    description: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "version_id": self.version_id,
            "timestamp": self.timestamp,
            "node_count": self.node_count,
            "edge_count": self.edge_count,
            "description": self.description,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> GraphVersion:
        return cls(
            version_id=data["version_id"],
            timestamp=data["timestamp"],
            node_count=data["node_count"],
            edge_count=data["edge_count"],
            description=data.get("description", ""),
            metadata=data.get("metadata", {}),
        )
