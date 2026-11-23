from __future__ import annotations

import httpx
import pytest

from framework.governance.request_guard import OutOfScopeError
from framework.gql.introspection import (
    IntrospectionStatus,
    run_introspection,
    _build_introspection_query,
)


def test_build_introspection_query_default():
    q = _build_introspection_query(max_depth=4)
    assert "IntrospectionQuery" in q
    assert "__schema" in q
    assert "TypeRef" in q
    assert q.count("ofType") >= 4


def test_build_introspection_query_depth_1():
    q = _build_introspection_query(max_depth=1)
    assert q.count("ofType {") == 1
    assert q.count("kind") >= 2


def test_run_introspection_invalid_url():
    """Out-of-scope hosts are blocked by the per-request guard, not by DNS."""
    with pytest.raises(OutOfScopeError, match="nonexistent.example.com"):
        run_introspection("http://nonexistent.example.com/graphql", timeout=2)


def test_run_introspection_not_graphql():
    """A 200 response without GraphQL payload must be reported as NOT_GRAPHQL."""
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="not a graphql response")

    # In-scope synthetic host; transport is mocked, no real network access.
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        result = run_introspection("https://lab.example/graphql", http_client=client)
    assert result.status == IntrospectionStatus.NOT_GRAPHQL
    assert result.status_code == 200


def test_discover_endpoints_empty_target():
    from framework.gql.discovery import discover_endpoints
    with pytest.raises(OutOfScopeError, match="nonexistent.local"):
        discover_endpoints("http://nonexistent.local/graphql", timeout=1)


def test_analyze_auth_invalid():
    from framework.gql.auth import analyze_auth
    with pytest.raises(OutOfScopeError, match="nonexistent.example.com"):
        analyze_auth("http://nonexistent.example.com/graphql", auth_header="Bearer test", timeout=1)


SAMPLE_INTROSPECTION_DATA = {
    "queryType": {"name": "Query"},
    "mutationType": None,
    "subscriptionType": None,
    "types": [
        {"kind": "OBJECT", "name": "Query", "description": None,
         "fields": [{"name": "ping", "description": None, "args": [],
                     "type": {"kind": "SCALAR", "name": "String", "ofType": None},
                     "isDeprecated": False, "deprecationReason": None}]},
        {"kind": "SCALAR", "name": "String", "description": None, "fields": None},
    ],
    "directives": [],
}


def test_graphql_adapter_parse_no_network():
    """Verify the parser + risk analysis pipeline works without network."""
    from framework.gql.parser import parse
    from framework.gql.risk import analyze_operations

    schema = parse(SAMPLE_INTROSPECTION_DATA)
    assert schema.query_type == "Query"
    assert len(schema.queries) == 1

    findings = analyze_operations(queries=schema.queries, mutations=[])
    ping_findings = [f for f in findings if f.operation_name == "ping"]
    assert len(ping_findings) == 0  # "ping" is "info", which is skipped


def test_full_pipeline_without_network():
    """Integration: parser → risk → variants without any HTTP calls."""
    from framework.gql.parser import parse
    from framework.gql.risk import analyze_operations
    from framework.gql.variants import generate_variants, variants_to_json
    import json

    schema = parse(SAMPLE_INTROSPECTION_DATA)
    types_by_name = {t.name: t for t in schema.types}

    risk = analyze_operations(queries=schema.queries, mutations=[])
    assert isinstance(risk, list)

    ops = [{"type": "query", "name": "ping", "args_json": "[]", "return_type": "String"}]
    variants = generate_variants(ops, types_by_name, strategy="single", max_depth=3)
    assert len(variants) >= 1

    json_output = variants_to_json(variants)
    parsed = json.loads(json_output)
    assert isinstance(parsed, list)
