from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional
from pyjsparser import parse

logger = logging.getLogger(__name__)

@dataclass
class CallNode:
    id: str
    label: str
    node_type: str # "function", "http_call", "sink", "endpoint"
    properties: dict[str, Any] = field(default_factory=dict)

@dataclass
class CallEdge:
    source_id: str
    target_id: str
    edge_type: str # "calls", "requests", "updates", "flows_to"
    properties: dict[str, Any] = field(default_factory=dict)

class JSCallGraph:
    def __init__(self, js_file: Path):
        self.js_file = js_file
        self.nodes: dict[str, CallNode] = {}
        self.edges: list[CallEdge] = []
        self._current_function: Optional[str] = None

    def analyze(self) -> None:
        try:
            content = self.js_file.read_text(errors="ignore")
            ast = parse(content)
            self._visit(ast)
        except Exception as e:
            logger.error("CallGraph: failed to analyze %s: %s", self.js_file, e)

    def _visit(self, node: Any) -> None:
        if not isinstance(node, dict):
            return
        
        # 1. Detect Function Definitions
        if node.get("type") == "FunctionDeclaration":
            func_name = node.get("id", {}).get("name", "anonymous")
            func_id = f"func:{func_name}"
            self.add_node(func_id, func_name, "function")
            
            # Dive into function body
            prev_func = self._current_function
            self._current_function = func_id
            self._visit(node.get("body", {}))
            self._current_function = prev_func
            
        elif node.get("type") == "FunctionExpression":
            func_name = node.get("id", {}).get("name", "anonymous") if node.get("id") else "anonymous"
            func_id = f"func:{func_name}"
            self.add_node(func_id, func_name, "function")
            
            prev_func = self._current_function
            self._current_function = func_id
            self._visit(node.get("body", {}))
            self._current_function = prev_func
        
        elif node.get("type") == "ArrowFunctionExpression":
            func_id = f"func:arrow_{id(node)}"
            self.add_node(func_id, "arrow_func", "function")
            
            prev_func = self._current_function
            self._current_function = func_id
            self._visit(node.get("body", {}))
            self._current_function = prev_func

        # 2. Detect HTTP Calls (fetch, xhr, etc.)
        elif node.get("type") == "CallExpression":
            callee = node.get("callee", {})
            callee_name = self._get_callee_name(callee)
            
            if callee_name in ("fetch", "XMLHttpRequest", "axios", "$.ajax"):
                # This is an HTTP call
                call_id = f"http_call:{id(node)}"
                
                # Extract URL
                url = self._extract_url(node)
                method = self._extract_method(node)
                headers = self._extract_headers(node)
                
                self.add_node(call_id, f"{method} {url}", "http_call", {
                    "url": url,
                    "method": method,
                    "headers": headers,
                    "source_func": self._current_function
                })
                
                if self._current_function:
                    self.add_edge(self._current_function, call_id, "requests")
                
                # Link to endpoint node
                if url:
                    endpoint_id = f"endpoint:{url}"
                    self.add_node(endpoint_id, url, "endpoint")
                    self.add_edge(call_id, endpoint_id, "targets")
            
            # Recursively visit arguments
            for arg in node.get("arguments", []):
                self._visit(arg)
            self._visit(callee)

        # 3. Detect Sinks (innerHTML, eval, etc.)
        elif node.get("type") == "AssignmentExpression":
            left = node.get("left", {})
            if left.get("type") == "MemberExpression":
                prop = left.get("property", {}).get("name", "")
                if prop in ("innerHTML", "outerHTML", "src"):
                    sink_id = f"sink:{id(node)}"
                    self.add_node(sink_id, f"Sink: {prop}", "sink")
                    if self._current_function:
                        self.add_edge(self._current_function, sink_id, "updates")
            
            self._visit(node.get("left", {}))
            self._visit(node.get("right", {}))

        # Generic traversal
        for key, value in node.items():
            if isinstance(value, list):
                for item in value:
                    self._visit(item)
            elif isinstance(value, dict):
                self._visit(value)


    def _get_callee_name(self, callee: dict) -> str:
        if callee.get("type") == "Identifier":
            return callee.get("name", "")
        if callee.get("type") == "MemberExpression":
            # handle window.fetch or api.get
            obj = self._get_callee_name(callee.get("object", {}))
            prop = callee.get("property", {}).get("name", "")
            return f"{obj}.{prop}"
        return ""

    def _extract_url(self, node: dict) -> str:
        args = node.get("arguments", [])
        if not args: 
            return "unknown"
        first_arg = args[0]
        if first_arg.get("type") == "Literal" and isinstance(first_arg.get("value"), str):
            return first_arg["value"]
        if first_arg.get("type") == "TemplateLiteral":
            # Simple template literal extraction
            quasis = first_arg.get("quasis", [])
            return "".join([q.get("value", {}).get("raw", "") for q in quasis])
        return "dynamic_url"

    def _extract_method(self, node: dict) -> str:
        args = node.get("arguments", [])
        if len(args) < 2:
            return "GET"

        
        # Look for options object (usually the 2nd arg in fetch)
        options = args[1]
        if options.get("type") == "ObjectExpression":
            for prop in options.get("properties", []):
                if prop.get("key", {}).get("name") == "method":
                    val = prop.get("value", {})
                    if val.get("type") == "Literal":
                        return val.get("value", "GET")
        return "GET"

    def _extract_headers(self, node: dict) -> dict[str, Any]:
        headers: dict[str, Any] = {}
        args = node.get("arguments", [])
        if len(args) < 2:
            return headers

        
        options = args[1]
        if options.get("type") == "ObjectExpression":
            for prop in options.get("properties", []):
                if prop.get("key", {}).get("name") == "headers":
                    header_val = prop.get("value", {})
                    if header_val.get("type") == "ObjectExpression":
                        for h_prop in header_val.get("properties", []):
                            k = h_prop.get("key", {}).get("name", "unknown")
                            v = h_prop.get("value", {})
                            if v.get("type") == "Literal":
                                headers[k] = v.get("value")
        return headers

    def add_node(self, node_id: str, label: str, node_type: str, props: Optional[dict[str, Any]] = None) -> None:
        if props is None:
            props = {}

        if node_id not in self.nodes:
            self.nodes[node_id] = CallNode(
                id=node_id, label=label, node_type=node_type, properties=props
            )
        else:
            self.nodes[node_id].properties.update(props)

    def add_edge(self, source_id: str, target_id: str, edge_type: str, **props: Any) -> None:
        self.edges.append(CallEdge(source_id, target_id, edge_type, props))

    def to_dict(self) -> dict[str, Any]:
        return {
            "nodes": {nid: n.__dict__ for nid, n in self.nodes.items()},
            "edges": [e.__dict__ for e in self.edges],
            "file": str(self.js_file)
        }
