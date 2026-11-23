from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlparse

from framework.attack_graph import AttackGraph

logger = logging.getLogger(__name__)

ID_PARAM_PATTERNS = [
    re.compile(p, re.IGNORECASE) for p in [
        r"(^|_)id$", r"(^|_)uuid$", r"(^|_)guid$",
        r"(^|_)order(_?id)?$", r"(^|_)user(_?id)?$",
        r"(^|_)account(_?id)?$", r"(^|_)customer(_?id)?$",
        r"(^|_)booking(_?id)?$", r"(^|_)wallet(_?id)?$",
        r"(^|_)payment(_?id)?$", r"(^|_)transaction(_?id)?$",
        r"(^|_)invoice(_?id)?$", r"(^|_)profile(_?id)?$",
        r"(^|_)owner(_?id)?$", r"(^|_)resource(_?id)?$",
        r"(^|_)object(_?id)?$", r"(^|_)item(_?id)?$",
        r"(^|_)product(_?id)?$", r"(^|_)card(_?id)?$",
        r"(^|_)token$", r"(^|_)key$", r"(^|_)code$",
        r"(^|_)email$", r"(^|_)phone$",
    ]
]


@dataclass
class Parameter:
    name: str
    value: str = ""
    location: str = "query"  # query, body, json, header, path
    param_type: str = "string"  # uuid, int, string, email, token
    endpoint: str = ""
    is_idor_candidate: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name, "value": self.value,
            "location": self.location, "param_type": self.param_type,
            "endpoint": self.endpoint, "is_idor_candidate": self.is_idor_candidate,
        }


@dataclass
class ParameterSet:
    endpoint: str
    method: str = "GET"
    params: list[Parameter] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    body_params: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "endpoint": self.endpoint, "method": self.method,
            "params": [p.to_dict() for p in self.params],
            "headers": dict(self.headers),
            "body_params": dict(self.body_params),
        }


class ParameterExtractor:
    def extract_from_url(self, url: str) -> list[Parameter]:
        params: list[Parameter] = []
        parsed = urlparse(url)
        if parsed.query:
            qs = parse_qs(parsed.query, keep_blank_values=True)
            for name, values in qs.items():
                value = values[0] if values else ""
                param = Parameter(
                    name=name, value=value, location="query",
                    param_type=self._classify_type(value),
                    endpoint=f"{parsed.scheme}://{parsed.hostname or ''}{parsed.path}",
                    is_idor_candidate=self._is_idor_candidate(name, value),
                )
                params.append(param)
        return params

    def extract_from_body(self, body: str, content_type: str = "") -> list[Parameter]:
        params: list[Parameter] = []
        if not body or not body.strip():
            return params
        if "json" in content_type or body.strip().startswith("{"):
            try:
                data = json.loads(body)
                params.extend(self._extract_json_params(data))
            except json.JSONDecodeError:
                pass
        elif "form" in content_type or "urlencoded" in content_type:
            qs = parse_qs(body, keep_blank_values=True)
            for name, values in qs.items():
                value = values[0] if values else ""
                params.append(Parameter(
                    name=name, value=value, location="body",
                    param_type=self._classify_type(value),
                    is_idor_candidate=self._is_idor_candidate(name, value),
                ))
        return params

    def extract_from_attack_graph(self, graph: AttackGraph) -> dict[str, ParameterSet]:
        result: dict[str, ParameterSet] = {}
        for node_id, node in graph.nodes.items():
            if node.node_type not in ("url", "endpoint"):
                continue
            
            params: list[Parameter] = []
            
            # 1. Standard URL extraction
            params.extend(self.extract_from_url(node.label))
            
            # 2. Body extraction if available
            body = node.properties.get("body", "")
            content_type = node.properties.get("content_type", "")
            if body and content_type:
                params.extend(self.extract_from_body(body, content_type))
            
            # 3. Extract from linked parameter nodes (from JS Discovery etc.)
            # Look for edges of type 'has_parameter' where this node is the source
            for edge in graph.edges:
                if edge.source_id == node_id and edge.edge_type == "has_parameter":
                    param_node = graph.nodes.get(edge.target_id)
                    if param_node and param_node.node_type == "parameter":
                        params.append(Parameter(
                            name=param_node.properties.get("name", param_node.label),
                            location=param_node.properties.get("location", "query"),
                            param_type=param_node.properties.get("type", "string"),
                            endpoint=node.label,
                            is_idor_candidate=self._is_idor_candidate(
                                param_node.properties.get("name", param_node.label), 
                                ""
                            ),
                        ))
            
            if params:
                key = node.label
                result[key] = ParameterSet(
                    endpoint=node.label,
                    params=params,
                    headers=node.properties.get("headers", {}),
                    body_params={p.name: p.value for p in params if p.location in ("body", "json")},
                )
        return result

    def get_idor_candidates(self, graph: AttackGraph) -> list[tuple[str, Parameter]]:
        candidates: list[tuple[str, Parameter]] = []
        for url, param_set in self.extract_from_attack_graph(graph).items():
            for p in param_set.params:
                if p.is_idor_candidate:
                    candidates.append((url, p))
        return candidates

    def extract_graphql_variables(self, gql_request: dict[str, Any]) -> list[Parameter]:
        params: list[Parameter] = []
        variables = gql_request.get("variables", {})
        if isinstance(variables, dict):
            for name, value in variables.items():
                val = str(value) if value is not None else ""
                params.append(Parameter(
                    name=name, value=val, location="graphql",
                    param_type=self._classify_type(val),
                    is_idor_candidate=self._is_idor_candidate(name, val),
                ))
        query = gql_request.get("query", "")
        if query:
            for match in re.finditer(r'\$(\w+)', query):
                var_name = match.group(1)
                if var_name not in {p.name for p in params}:
                    params.append(Parameter(
                        name=var_name, value="", location="graphql",
                        param_type="unknown",
                        is_idor_candidate=self._is_idor_candidate(var_name, ""),
                    ))
        return params

    def extract_from_openapi(self, spec: dict[str, Any]) -> dict[str, ParameterSet]:
        result: dict[str, ParameterSet] = {}
        base_url = ""
        for server in spec.get("servers", []):
            base_url = server.get("url", base_url)
        for path, methods in spec.get("paths", {}).items():
            if not isinstance(methods, dict):
                continue
            for method, op in methods.items():
                if method.upper() not in ("GET", "POST", "PUT", "DELETE", "PATCH"):
                    continue
                params: list[Parameter] = []
                for p in op.get("parameters", []):
                    if isinstance(p, dict):
                        params.append(Parameter(
                            name=p.get("name", ""),
                            location=p.get("in", "query"),
                            param_type=p.get("schema", {}).get("type", "string"),
                            endpoint=path,
                        ))
                if op.get("requestBody"):
                    rb = op["requestBody"]
                    content = rb.get("content", {})
                    for ct, schema_info in content.items():
                        schema = schema_info.get("schema", {})
                        for prop_name, prop_schema in schema.get("properties", {}).items():
                            params.append(Parameter(
                                name=prop_name, location="json",
                                param_type=prop_schema.get("type", "string"),
                                endpoint=path,
                                is_idor_candidate=self._is_idor_candidate(prop_name, ""),
                            ))
                key = f"{method.upper()} {base_url}{path}"
                result[key] = ParameterSet(endpoint=path, method=method.upper(), params=params)
        return result

    def extract_path_params(self, url: str) -> list[Parameter]:
        params: list[Parameter] = []
        parsed = urlparse(url)
        segments = parsed.path.split("/")
        for i, seg in enumerate(segments):
            if re.match(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', seg, re.IGNORECASE):
                name = segments[i - 1].rstrip("s") + "_id" if i > 0 and segments[i - 1] else f"path_id_{i}"
                params.append(Parameter(name=name, value=seg, location="path", param_type="uuid", endpoint=url, is_idor_candidate=True))
            elif re.match(r'^\d+$', seg):
                name = segments[i - 1].rstrip("s") + "_id" if i > 0 and segments[i - 1] else f"path_id_{i}"
                params.append(Parameter(name=name, value=seg, location="path", param_type="int", endpoint=url, is_idor_candidate=True))
        return params

    def _extract_json_params(self, data: Any, prefix: str = "") -> list[Parameter]:
        params: list[Parameter] = []
        if isinstance(data, dict):
            for key, value in data.items():
                full_key = f"{prefix}.{key}" if prefix else key
                if isinstance(value, (dict, list)):
                    params.extend(self._extract_json_params(value, full_key))
                else:
                    val = str(value) if value is not None else ""
                    params.append(Parameter(
                        name=full_key, value=val, location="json",
                        param_type=self._classify_type(val),
                        is_idor_candidate=self._is_idor_candidate(key, val),
                    ))
        return params

    @staticmethod
    def _classify_type(value: str) -> str:
        if not value:
            return "empty"
        if re.match(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', value, re.IGNORECASE):
            return "uuid"
        if value.isdigit() and len(value) <= 10:
            return "int"
        if "@" in value and "." in value.split("@")[-1]:
            return "email"
        if len(value) > 40 and re.match(r'^[A-Za-z0-9+/=_-]+$', value):
            return "token"
        return "string"

    @staticmethod
    def _is_idor_candidate(name: str, value: str) -> bool:
        if ParameterExtractor._classify_type(value) in ("uuid", "int", "email", "token"):
            for pattern in ID_PARAM_PATTERNS:
                if pattern.search(name):
                    return True
        return False


def generate_payloads_for_params(params: list[Parameter], vuln_type: str) -> dict[str, list[str]]:
    """Generate test payloads for real parameters based on vulnerability type."""
    payloads: dict[str, list[str]] = {}
    sqli_payloads = ["' OR '1'='1", "1; SELECT 1", "1' AND 1=1--"]
    xss_payloads = ["<script>alert(1)</script>", "\"><img src=x onerror=alert(1)>"]
    ssrf_payloads = ["http://127.0.0.1:80/", "http://169.254.169.254/", "file:///etc/passwd"]
    lfi_payloads = ["../../etc/passwd", "....//....//etc/passwd", "/etc/passwd%00"]
    cmdi_payloads = ["; id", "| id", "$(id)", "`id`"]
    ssti_payloads = ["{{7*7}}", "${7*7}", "<%= 7*7 %>"]
    oob_payloads = ["http://callback.example.com/?p=test"]

    payload_map = {
        "sqli": sqli_payloads, "xss": xss_payloads,
        "ssrf": ssrf_payloads, "lfi": lfi_payloads,
        "cmdi": cmdi_payloads, "ssti": ssti_payloads,
        "oob": oob_payloads,
    }

    templates = payload_map.get(vuln_type, [vuln_type])
    for p in params:
        payloads[p.name] = templates[:2]  # limit to 2 payloads per param
    return payloads
