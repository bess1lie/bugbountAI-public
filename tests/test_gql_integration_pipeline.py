"""Integration tests: GQL schema → Attack Graph → Hypothesis Generator.

These tests verify the full pipeline WITHOUT network calls, using synthetic
introspection data. They chain together:
  parser → risk → attack_graph → hypothesis
"""

from __future__ import annotations
import pytest

from framework.gql.parser import parse
from framework.gql.risk import analyze_operations
from framework.attack_graph import AttackGraph, AttackGraphBuilder
from framework.hypothesis import HypothesisGenerator


SAMPLE_SCHEMA = {
    "queryType": {"name": "Query"},
    "mutationType": {"name": "Mutation"},
    "subscriptionType": None,
    "types": [
        {"kind": "OBJECT", "name": "Query", "description": None,
         "fields": [
             {"name": "user", "description": "Get user by ID",
              "args": [{"name": "id", "type": {"kind": "NON_NULL", "name": None,
                        "ofType": {"kind": "SCALAR", "name": "ID", "ofType": None}}}],
              "type": {"kind": "OBJECT", "name": "User", "ofType": None},
              "isDeprecated": False, "deprecationReason": None},
             {"name": "ping", "description": "Health check",
              "args": [],
              "type": {"kind": "SCALAR", "name": "String", "ofType": None},
              "isDeprecated": False, "deprecationReason": None},
         ]},
        {"kind": "OBJECT", "name": "Mutation", "description": None,
         "fields": [
             {"name": "deleteUser", "description": "Delete a user",
              "args": [{"name": "userId", "type": {"kind": "NON_NULL", "name": None,
                        "ofType": {"kind": "SCALAR", "name": "ID", "ofType": None}}}],
              "type": {"kind": "SCALAR", "name": "Boolean", "ofType": None},
              "isDeprecated": False, "deprecationReason": None},
             {"name": "updateEmail", "description": "Update user email",
              "args": [{"name": "email", "type": {"kind": "SCALAR", "name": "String", "ofType": None}}],
              "type": {"kind": "SCALAR", "name": "Boolean", "ofType": None},
              "isDeprecated": False, "deprecationReason": None},
         ]},
        {"kind": "OBJECT", "name": "User", "description": "A user",
         "fields": [
             {"name": "id", "description": None, "args": [],
              "type": {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": "ID", "ofType": None}},
              "isDeprecated": False, "deprecationReason": None},
             {"name": "email", "description": None, "args": [],
              "type": {"kind": "SCALAR", "name": "String", "ofType": None},
              "isDeprecated": False, "deprecationReason": None},
         ]},
        {"kind": "SCALAR", "name": "String", "description": None, "fields": None},
        {"kind": "SCALAR", "name": "ID", "description": None, "fields": None},
        {"kind": "SCALAR", "name": "Boolean", "description": None, "fields": None},
    ],
    "directives": [],
}


def test_parser_to_risk():
    """parser → risk: verify that dangerous mutations are classified correctly."""
    schema = parse(SAMPLE_SCHEMA)
    findings = analyze_operations(queries=schema.queries, mutations=schema.mutations)

    # deleteUser should be critical
    delete_findings = [f for f in findings if f.operation_name == "deleteUser"]
    assert len(delete_findings) == 1
    assert delete_findings[0].severity == "critical"

    # updateEmail should be medium (with IDOR arg "email")
    update_findings = [f for f in findings if f.operation_name == "updateEmail"]
    assert len(update_findings) == 1
    assert update_findings[0].severity == "medium"


def test_graph_from_gql():
    """parser → attack_graph: verify GQL nodes populate the graph."""
    schema = parse(SAMPLE_SCHEMA)
    findings = analyze_operations(queries=schema.queries, mutations=schema.mutations)

    graph = AttackGraph()
    builder = AttackGraphBuilder()
    builder.from_gql_schema(graph, "api.example.com", schema, risk_findings=findings)

    s = graph.summary()
    assert s["nodes"] >= 1

    # Should have graphql_endpoint, queries, mutations, risk findings
    types = s["by_type"]
    assert "graphql_endpoint" in types
    assert "graphql_query" in types
    assert "graphql_mutation" in types
    assert "gql_risk_finding" in types

    # Should have 2 queries (user, ping) + 2 mutations
    assert types["graphql_query"] == 2
    assert types["graphql_mutation"] == 2


@pytest.mark.asyncio
async def test_gql_hypotheses():
    """parser → risk → graph → hypothesis: verify GQL patterns fire."""
    schema = parse(SAMPLE_SCHEMA)
    findings = analyze_operations(queries=schema.queries, mutations=schema.mutations)

    graph = AttackGraph()
    builder = AttackGraphBuilder()
    builder.from_gql_schema(graph, "api.example.com", schema, risk_findings=findings)

    gen = HypothesisGenerator()
    hs = await gen.from_graph(graph, "api.example.com")

    # Should generate at least:
    # - introspection_exposed (graphql_endpoint node)
    # - graphql_idor_query (user query has "id" arg)
    # - dangerous_mutation (deleteUser)
    # - risk_finding (critical deleteUser + medium updateEmail)
    pattern_names = {h.pattern_name for h in hs}
    assert "graphql_introspection_exposed" in pattern_names
    assert "graphql_idor_query" in pattern_names
    assert "graphql_dangerous_mutation" in pattern_names
    assert "graphql_risk_finding" in pattern_names


@pytest.mark.asyncio
async def test_gql_hypothesis_confidences():
    """Verify confidence scores for different severity levels."""
    schema = parse(SAMPLE_SCHEMA)
    findings = analyze_operations(queries=schema.queries, mutations=schema.mutations)

    graph = AttackGraph()
    builder = AttackGraphBuilder()
    builder.from_gql_schema(graph, "api.example.com", schema, risk_findings=findings)

    gen = HypothesisGenerator()
    hs = await gen.from_graph(graph, "api.example.com")

    # Introspection exposed should have high confidence
    intro_hs = [h for h in hs if h.pattern_name == "graphql_introspection_exposed"]
    assert len(intro_hs) == 1
    assert intro_hs[0].confidence >= 0.8

    # Risk findings should have descending confidence by severity
    risk_hs = [h for h in hs if h.pattern_name == "graphql_risk_finding"]
    for rh in risk_hs:
        assert 0.3 <= rh.confidence <= 0.9
