from __future__ import annotations

from framework.gql.parser import Field, FieldArg, ArgType, SchemaType
from framework.gql.query_builder import build_query, build_mutation, build_as_json


SAMPLE_TYPES = {
    "Query": SchemaType(
        kind="OBJECT", name="Query", description=None,
        fields=[
            Field(name="hello", description=None,
                  args=[FieldArg(name="name", type=ArgType(kind="SCALAR", name="String", of_type="String"))],
                  return_type=ArgType(kind="SCALAR", name="String", of_type="String")),
            Field(name="user", description=None,
                  args=[FieldArg(name="id", type=ArgType(kind="NON_NULL", name="ID", of_type="ID!"))],
                  return_type=ArgType(kind="OBJECT", name="User", of_type="User")),
        ],
    ),
    "User": SchemaType(
        kind="OBJECT", name="User", description=None,
        fields=[
            Field(name="id", description=None, args=[],
                  return_type=ArgType(kind="NON_NULL", name="ID", of_type="ID!")),
            Field(name="email", description=None, args=[],
                  return_type=ArgType(kind="SCALAR", name="String", of_type="String")),
        ],
    ),
    "String": SchemaType(kind="SCALAR", name="String", description=None, fields=[]),
    "ID": SchemaType(kind="SCALAR", name="ID", description=None, fields=[]),
}


def test_build_query():
    field = SAMPLE_TYPES["Query"].fields[0]
    q = build_query(field, SAMPLE_TYPES, max_depth=3)
    assert "query" in q
    assert "hello" in q
    assert "name" in q


def test_build_query_with_args():
    field = SAMPLE_TYPES["Query"].fields[0]
    q = build_query(field, SAMPLE_TYPES, max_depth=3)
    assert "name: " in q


def test_build_query_nested():
    field = SAMPLE_TYPES["Query"].fields[1]
    q = build_query(field, SAMPLE_TYPES, max_depth=3)
    assert "user" in q
    assert "id" in q
    assert "email" in q


def test_build_mutation():
    field = Field(name="deleteUser", description=None,
                  args=[FieldArg(name="id", type=ArgType(kind="NON_NULL", name="ID", of_type="ID!"))],
                  return_type=ArgType(kind="SCALAR", name="Boolean", of_type="Boolean"))
    q = build_mutation(field, SAMPLE_TYPES, max_depth=3)
    assert "mutation" in q
    assert "DO NOT AUTO-RUN" in q


def test_build_as_json():
    payload = build_as_json("{ hello }", "query", "hello")
    assert "query" in payload
    assert "operation" in payload
    assert "hello" in payload


def test_build_as_json_mutation_warning():
    payload = build_as_json("{ deleteUser }", "mutation", "deleteUser")
    assert "warning" in payload


def test_build_query_max_depth():
    field = SAMPLE_TYPES["Query"].fields[1]
    q_shallow = build_query(field, SAMPLE_TYPES, max_depth=1)
    q_deep = build_query(field, SAMPLE_TYPES, max_depth=5)
    assert len(q_shallow) <= len(q_deep)
