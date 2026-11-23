from __future__ import annotations

import logging
import re
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional
from pyjsparser import parse

logger = logging.getLogger(__name__)

@dataclass
class ParameterModel:
    name: str
    type: str # "query", "path", "body", "json", "multipart", "gql_var"
    location: str # "query", "body", "path"
    description: str = ""
    example_value: Optional[str] = None
    is_required: bool = False
    confidence: float = 0.5

@dataclass
class EndpointParameters:
    endpoint: str
    parameters: dict[str, ParameterModel] = field(default_factory=dict)
    
    def add_parameter(self, param: ParameterModel):
        if param.name not in self.parameters or param.confidence > self.parameters[param.name].confidence:
            self.parameters[param.name] = param

class ParameterDiscovery:
    def __init__(self):
        self.endpoint_map: dict[str, EndpointParameters] = {}

    def discover_from_js(self, js_file: Path) -> None:
        try:
            content = js_file.read_text(errors="ignore")
            
            # 1. Extract from fetch()
            fetch_pattern = re.compile(r'fetch\s*\(\s*["\']([^"\']+)["\']\s*(?:,\s*\{([^}]*)\})?\s*\)', re.DOTALL)
            for url, options in fetch_pattern.findall(content):
                self._add_param(url, ParameterModel(name="url", type="url", location="query", confidence=0.8))
                if options:
                    body_keys = re.findall(r'["\']?([a-zA-Z0-9_]+)["\']?\s*:', options)
                    for key in body_keys:
                        if key not in ("method", "headers", "body", "mode", "credentials", "cache", "signal"):
                            self._add_param(url, ParameterModel(name=key, type="json", location="body", confidence=0.7))

            # 2. Extract from axios calls: axios.get('/api', { params: { id: 1 } }) or axios.post('/api', { id: 1 })
            # Axios methods: get, post, put, patch, delete
            axios_pattern = re.compile(r'axios\.(get|post|put|patch|delete)\s*\(\s*["\']([^"\']+)["\']\s*(?:,\s*(\{.*?\})\s*)?\)', re.DOTALL)
            for method, url, options in axios_pattern.findall(content):
                self._add_param(url, ParameterModel(name="url", type="url", location="query", confidence=0.8))
                if options:
                    # Look for params: { ... } or just a body { ... }
                    # Extract keys from any object-like structure in the options
                    body_keys = re.findall(r'["\']?([a-zA-Z0-9_]+)["\']?\s*:', options)
                    for key in body_keys:
                        if key not in ("params", "headers", "timeout", "auth", "validateStatus"):
                            self._add_param(url, ParameterModel(name=key, type="json", location="body", confidence=0.7))
                    
                    # Specifically look for params object: params: { id: 1 }
                    params_match = re.search(r'params\s*:\s*\{([^}]*)\}', options)
                    if params_match:
                        param_keys = re.findall(r'["\']?([a-zA-Z0-9_]+)["\']?\s*:', params_match.group(1))
                        for key in param_keys:
                            self._add_param(url, ParameterModel(name=key, type="query", location="query", confidence=0.9))

            # 3. Extract from XMLHttpRequest
            xhr_pattern = re.compile(r'\.open\s*\(\s*["\']([A-Z]+)["\']\s*,\s*["\']([^"\']+)["\']', re.DOTALL)
            for method, url in xhr_pattern.findall(content):
                self._add_param(url, ParameterModel(name="url", type="url", location="query", confidence=0.8))

            # 4. General pattern for JSON-like objects often found in JS bundles (e.g., API endpoint definitions)
            # Matches things like { endpoint: "/api/user", params: ["id", "name"] }
            api_def_pattern = re.compile(r'endpoint\s*:\s*["\']([^"\']+)["\']\s*,\s*params\s*:\s*\[([^\]]*)\]', re.DOTALL)
            for url, params_str in api_def_pattern.findall(content):
                params = [p.strip(" \"'") for p in params_str.split(',')]
                for p in params:
                    if p:
                        self._add_param(url, ParameterModel(name=p, type="string", location="query", confidence=0.8))

        except Exception as e:
            logger.debug("ParameterDiscovery: JS analysis failed for %s: %s", js_file, e)

    def discover_from_http(self, response_data: dict[str, Any]) -> None:
        body = response_data.get("body", "")
        url = response_data.get("url", "")
        
        # 1. Extract from HTML forms
        if "<form" in body.lower():
            # Extract input names
            inputs = re.findall(r'<input[^>]*name=["\']([^"\']+)["\']', body, re.IGNORECASE)
            for name in inputs:
                self._add_param(url, ParameterModel(
                    name=name,
                    type="body",
                    location="body",
                    confidence=0.9
                ))

        # 2. Extract from JSON response (heuristics for API keys/params)
        if "application/json" in response_data.get("headers", {}).get("Content-Type", "").lower():
                try:
                    data = json.loads(body)
                    self._extract_from_json(url, data)
                except Exception:
                    pass


    def discover_from_gql(self, gql_query: str, endpoint: str) -> None:
        # Extract variables from GraphQL query
        # e.g. query getUser($id: ID!) { ... }
        vars_match = re.search(r'\(\s*([^\)]+)\s*\)', gql_query)
        if vars_match:
            vars_str = vars_match.group(1)
            for var in vars_str.split(','):
                var_name = var.strip().lstrip('$')
                if var_name:
                    self._add_param(endpoint, ParameterModel(
                        name=var_name,
                        type="gql_var",
                        location="body",
                        confidence=1.0
                    ))

    def _visit(self, node: Any) -> None:
        if not isinstance(node, dict):
            return

        # Look for HTTP calls to extract parameters from URLs or bodies
        if node.get("type") == "CallExpression":
            callee = node.get("callee", {})
            callee_name = self._get_callee_name(callee)
            
            if callee_name in ("fetch", "XMLHttpRequest", "axios", "$.ajax"):
                # Extract URL and parameters
                url = self._extract_url(node)
                if url != "unknown":
                    # Query params in URL
                    if "?" in url:
                        query_string = url.split("?", 1)[1]
                        for pair in query_string.split("&"):
                            if "=" in pair:
                                name = pair.split("=", 1)[0]
                                self._add_param(url, ParameterModel(
                                    name=name,
                                    type="query",
                                    location="query",
                                    confidence=0.9
                                ))

                # Body parameters (JSON keys)
                options = self._extract_options(node)
                if options:
                    body = options.get("body")
                    if body and isinstance(body, dict):
                        self._extract_from_json(url, body)

        for key, value in node.items():
            if isinstance(value, list):
                for item in value:
                    self._visit(item)
            elif isinstance(value, dict):
                self._visit(value)

    def _extract_from_json(self, endpoint: str, data: Any) -> None:
        if isinstance(data, dict):
            for k, v in data.items():
                self._add_param(endpoint, ParameterModel(
                    name=k,
                    type="json",
                    location="body",
                    confidence=0.7
                ))
                self._extract_from_json(endpoint, v)
        elif isinstance(data, list):
            for item in data:
                self._extract_from_json(endpoint, item)

    def _add_param(self, endpoint: str, param: ParameterModel) -> None:
        param.type = self._infer_type(param.name)
        if endpoint not in self.endpoint_map:
            self.endpoint_map[endpoint] = EndpointParameters(endpoint=endpoint)
        self.endpoint_map[endpoint].add_parameter(param)

    def _infer_type(self, name: str) -> str:
        name_lower = name.lower()
        if "uuid" in name_lower or (name_lower.endswith("id") and len(name) > 3):
            return "uuid"
        if "email" in name_lower:
            return "email"
        if "token" in name_lower or "jwt" in name_lower:
            return "token"
        if "amount" in name_lower:
            return "amount"
        if "currency" in name_lower:
            return "currency"
        if "url" in name_lower or "redirect" in name_lower:
            return "url"
        return "string"

    def _get_callee_name(self, callee: dict) -> str:
        if callee.get("type") == "Identifier":
            return callee.get("name", "")
        if callee.get("type") == "MemberExpression":
            obj = self._get_callee_name(callee.get("object", {}))
            prop = callee.get("property", {}).get("name", "")
            return f"{obj}.{prop}" if obj else prop
        return ""

    def _extract_url(self, node: dict) -> str:
        args = node.get("arguments", [])
        if not args:
            return "unknown"
        first_arg = args[0]
        if first_arg.get("type") == "Literal" and isinstance(first_arg.get("value"), str):
            return first_arg["value"]
        return "unknown"

    def _extract_options(self, node: dict) -> Optional[dict]:
        args = node.get("arguments", [])
        if len(args) < 2:
            return None
        options_node = args[1]
        if options_node.get("type") == "ObjectExpression":
            options = {}
            for prop in options_node.get("properties", []):
                key = prop.get("key", {}).get("name")
                val = prop.get("value", {})
                if key == "body" and val.get("type") == "ObjectExpression":
                    body_dict = {}
                    for bprop in val.get("properties", []):
                        bk = bprop.get("key", {}).get("name")
                        if bk:
                            body_dict[bk] = True # Just mark existence
                    options["body"] = body_dict
            return options
        return None
