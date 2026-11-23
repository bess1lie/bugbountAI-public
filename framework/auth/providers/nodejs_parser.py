from __future__ import annotations

import json
import logging
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

NODE_PARSER_SCRIPT = r"""
const fs = require('fs');
const src = fs.readFileSync('{input_file}', 'utf8');

let ast;
try {
    try { const acorn = require('acorn'); ast = acorn.parse(src, {ecmaVersion: 2022, sourceType: 'module', locations: false}); }
    catch { const esprima = require('esprima'); ast = esprima.parseScript(src, {tolerant: true, loc: false}); }
} catch(e) { console.log(JSON.stringify({error: e.message})); process.exit(0); }

function walk(node, collector) {
    if (!node || typeof node !== 'object') return;
    if (node.type === 'Literal' && typeof node.value === 'string') {
        const v = node.value;
        if (v.startsWith('/') || v.startsWith('http') || v.includes('.json') || v.includes('graphql'))
            collector.strings.add(v);
        if (v.includes('Bearer ') || v.includes('apiKey') || v.includes('token'))
            collector.secrets.add(v);
    }
    if (node.type === 'CallExpression' && node.callee) {
        let name = '';
        if (node.callee.type === 'Identifier') name = node.callee.name;
        else if (node.callee.type === 'MemberExpression' && node.callee.property)
            name = node.callee.property.name || '';
        if (['fetch','get','post','put','delete','patch'].includes(name.toLowerCase()))
            collector.calls.push({method: name, args: node.arguments.length});
    }
    if (node.type === 'TemplateLiteral') {
        for (const q of node.quasis || []) {
            if (q.value && q.value.raw && (q.value.raw.includes('query') || q.value.raw.includes('mutation')))
                collector.graphql.add(q.value.raw.substring(0, 500));
        }
    }
    for (const key of Object.keys(node)) {
        const child = node[key];
        if (Array.isArray(child)) child.forEach(c => walk(c, collector));
        else walk(child, collector);
    }
}

const collector = {strings: new Set(), secrets: new Set(), calls: [], graphql: new Set()};
try { walk(ast, collector); } catch(e) {}
console.log(JSON.stringify({
    endpoints: Array.from(collector.strings).filter(s => (s.startsWith('/') || s.startsWith('http')) && s.length < 500),
    secrets: Array.from(collector.secrets),
    api_calls: collector.calls.length,
    graphql_snippets: Array.from(collector.graphql),
}));
"""


class NodeJSParser:
    def __init__(self):
        self._available: bool | None = None

    @property
    def is_available(self) -> bool:
        if self._available is None:
            self._available = shutil.which("node") is not None
        return self._available

    def parse_file(self, js_path: Path) -> dict[str, Any]:
        if not self.is_available:
            return {"error": "Node.js not installed", "endpoints": [], "secrets": [], "api_calls": 0}
        if not js_path.exists():
            return {"error": "File not found", "endpoints": [], "secrets": [], "api_calls": 0}

        try:
            script = NODE_PARSER_SCRIPT.replace("{input_file}", str(js_path.resolve()))
            with tempfile.NamedTemporaryFile(mode="w", suffix=".js", delete=False) as f:
                f.write(script)
                tmp_script = f.name

            result = subprocess.run(
                ["node", tmp_script],
                capture_output=True, text=True, timeout=30,
            )
            Path(tmp_script).unlink(missing_ok=True)

            if result.returncode != 0:
                return {"error": result.stderr.strip(), "endpoints": [], "secrets": [], "api_calls": 0}

            data = json.loads(result.stdout)
            return {
                "endpoints": data.get("endpoints", []),
                "secrets": data.get("secrets", []),
                "api_calls": data.get("api_calls", 0),
                "graphql_snippets": data.get("graphql_snippets", []),
            }
        except subprocess.TimeoutExpired:
            return {"error": "Node.js parse timeout", "endpoints": [], "secrets": [], "api_calls": 0}
        except json.JSONDecodeError:
            return {"error": "Invalid JSON from Node.js", "endpoints": [], "secrets": [], "api_calls": 0}
        except Exception as e:
            logger.debug("NodeJSParser failed: %s", e)
            return {"error": str(e), "endpoints": [], "secrets": [], "api_calls": 0}
