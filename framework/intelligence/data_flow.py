from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional
from pyjsparser import parse

logger = logging.getLogger(__name__)

@dataclass
class DataFlow:
    source: str
    sink: str
    variable_chain: list[str]
    confidence: float
    context: str
    node_id: Optional[str] = None

class DataFlowAnalyzer:
    def __init__(self, js_file: Path):
        self.js_file = js_file
        self.flows: list[DataFlow] = []
        
        # Known sources of user-controlled input
        self.sources = {
            "location.hash", "location.search", "location.href", 
            "document.referrer", "document.cookie", "window.name",
            "localStorage.getItem", "sessionStorage.getItem",
            "URLSearchParams.get"
        }
        
        # Known dangerous sinks
        self.sinks = {
            "innerHTML", "outerHTML", "document.write",
            "eval", "setTimeout", "setInterval", "Function",
            "location.href", "location.replace", "location.assign",
            "fetch", "XMLHttpRequest.open"
        }

    def analyze(self) -> list[DataFlow]:
        try:
            content = self.js_file.read_text(errors="ignore")
            
            # pyjsparser doesn't support async/await, so we strip them for analysis
            import re
            content = re.sub(r'\basync\b', '', content)
            content = re.sub(r'\bawait\b', '', content)
            
            ast = parse(content)
            
            # We track tainted variables per function scope
            # scope_stack: list[dict[var_name, source_origin]]
            self._visit(ast, scope_stack=[{}])
            
        except Exception as e:
            logger.debug("DataFlowAnalyzer: failed to analyze %s: %s", self.js_file, e)
        
        return self.flows

    def _visit(self, node: Any, scope_stack: list[dict[str, str]]) -> None:
        if not isinstance(node, dict):
            return

        # Handle scope (functions)
        if node.get("type") in ("FunctionDeclaration", "FunctionExpression", "ArrowFunctionExpression"):
            # Create a new scope for the function
            new_scope: dict[str, str] = {}
            
            # Visit function body with new scope
            body = node.get("body", {})
            self._visit(body, scope_stack + [new_scope])
            return

        # 1. Taint Assignment: var x = source()
        if node.get("type") == "VariableDeclarator":
            id_node = node.get("id", {})
            if id_node.get("type") == "Identifier":
                var_name = id_node.get("name")
                init_node = node.get("init", {})
                
                source = self._resolve_source(init_node, scope_stack)
                if source:
                    scope_stack[-1][var_name] = source
            
        # 2. Taint Propagation: x = y
        elif node.get("type") == "AssignmentExpression":
            left = node.get("left", {})
            right = node.get("right", {})
            
            # Resolve source of the right hand side
            source = self._resolve_source(right, scope_stack)
            
            if left.get("type") == "Identifier":
                var_name = left.get("name")
                if source:
                    scope_stack[-1][var_name] = source
                else:
                    # If assigned something non-tainted, we might clear the taint
                    # but for bug bounty, we often prefer false positives (over-tainting)
                    pass
            elif left.get("type") == "MemberExpression":
                # Check if this is a sink assignment: element.innerHTML = x
                prop = left.get("property", {}).get("name", "")
                if prop in self.sinks:
                    if source:
                        self.flows.append(DataFlow(
                            source=source,
                            sink=prop,
                            variable_chain=[source], # Simplified
                            confidence=0.8,
                            context="MemberExpression Assignment"
                        ))

        # 3. Taint Sink Call: eval(x), fetch(x)
        elif node.get("type") == "CallExpression":
            callee = node.get("callee", {})
            callee_name = self._get_callee_name(callee)
            
            if callee_name in self.sinks:
                # Check arguments for taint
                for arg in node.get("arguments", []):
                    source = self._resolve_source(arg, scope_stack)
                    if source:
                        self.flows.append(DataFlow(
                            source=source,
                            sink=callee_name,
                            variable_chain=[source],
                            confidence=0.8,
                            context="CallExpression"
                        ))
            
            # Visit arguments for nested calls
            for arg in node.get("arguments", []):
                self._visit(arg, scope_stack)
            self._visit(callee, scope_stack)

        # Generic traversal
        for key, value in node.items():
            if isinstance(value, list):
                for item in value:
                    self._visit(item, scope_stack)
            elif isinstance(value, dict):
                self._visit(value, scope_stack)

    def _resolve_source(self, node: Any, scope_stack: list[dict[str, str]]) -> Optional[str]:
        if not isinstance(node, dict):
            return None

        # 1. Direct Literal/Expression
        if node.get("type") == "Identifier":
            name = node.get("name")
            # Look up in scope stack (innermost first)
            for scope in reversed(scope_stack):
                if name in scope:
                    return scope[name]
            return None

        if node.get("type") == "MemberExpression":
            # Resolve the full member path (e.g., window.location.hash)
            path = self._get_member_path(node)
            for s in self.sources:
                if path == s or path.endswith(f".{s}"):
                    return s
            
            # Also check if the object part is tainted
            return self._resolve_source(node.get("object", {}), scope_stack)

        if node.get("type") == "CallExpression":
            callee = node.get("callee", {})
            callee_name = self._get_callee_name(callee)
            
            # Check if the function call itself is a source (e.g., localStorage.getItem)
            for s in self.sources:
                if s in callee_name:
                    return s
            
            # Also check if arguments are tainted (e.g., a function that transforms a source)
            for arg in node.get("arguments", []):
                res = self._resolve_source(arg, scope_stack)
                if res:
                    return res

                
        if node.get("type") == "BinaryExpression":
            # Taint propagates through concatenation
            left = self._resolve_source(node.get("left", {}), scope_stack)
            if left:
                return left

            return self._resolve_source(node.get("right", {}), scope_stack)
            
        if node.get("type") == "TemplateLiteral":
            for expr in node.get("expressions", []):
                res = self._resolve_source(expr, scope_stack)
                if res:
                    return res

                
        return None

    def _get_member_path(self, node: dict) -> str:
        if node.get("type") == "MemberExpression":
            obj = self._get_member_path(node.get("object", {}))
            prop = node.get("property", {}).get("name", "")
            return f"{obj}.{prop}" if obj else prop
        elif node.get("type") == "Identifier":
            return node.get("name", "")
        return ""

    def _get_callee_name(self, callee: dict) -> str:
        if callee.get("type") == "Identifier":
            return callee.get("name", "")
        if callee.get("type") == "MemberExpression":
            obj = self._get_callee_name(callee.get("object", {}))
            prop = callee.get("property", {}).get("name", "")
            return f"{obj}.{prop}" if obj else prop
        if callee.get("type") == "NewExpression":
            # handle new URLSearchParams(...)
            return self._get_callee_name(callee.get("callee", {}))
        return ""
