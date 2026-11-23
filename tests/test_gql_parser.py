from __future__ import annotations

from framework.gql.parser import parse


SAMPLE_INTROSPECTION = {
    "queryType": {"name": "Query"},
    "mutationType": {"name": "Mutation"},
    "subscriptionType": None,
    "types": [
        {
            "kind": "OBJECT",
            "name": "Query",
            "description": "Root query type",
            "fields": [
                {
                    "name": "user",
                    "description": "Get user by ID",
                    "args": [
                        {
                            "name": "id",
                            "type": {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": "ID", "ofType": None}},
                        }
                    ],
                    "type": {"kind": "OBJECT", "name": "User", "ofType": None},
                    "isDeprecated": False,
                    "deprecationReason": None,
                },
                {
                    "name": "ping",
                    "description": "Health check",
                    "args": [],
                    "type": {"kind": "SCALAR", "name": "String", "ofType": None},
                    "isDeprecated": False,
                    "deprecationReason": None,
                },
            ],
        },
        {
            "kind": "OBJECT",
            "name": "Mutation",
            "description": "Root mutation type",
            "fields": [
                {
                    "name": "deleteUser",
                    "description": "Delete a user",
                    "args": [
                        {
                            "name": "userId",
                            "type": {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": "ID", "ofType": None}},
                        }
                    ],
                    "type": {"kind": "SCALAR", "name": "Boolean", "ofType": None},
                    "isDeprecated": False,
                    "deprecationReason": None,
                }
            ],
        },
        {
            "kind": "OBJECT",
            "name": "User",
            "description": "A user",
            "fields": [
                {
                    "name": "id",
                    "description": None,
                    "args": [],
                    "type": {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": "ID", "ofType": None}},
                    "isDeprecated": False,
                    "deprecationReason": None,
                },
                {
                    "name": "email",
                    "description": None,
                    "args": [],
                    "type": {"kind": "SCALAR", "name": "String", "ofType": None},
                    "isDeprecated": False,
                    "deprecationReason": None,
                },
            ],
        },
        {
            "kind": "SCALAR",
            "name": "String",
            "description": None,
            "fields": None,
        },
        {
            "kind": "SCALAR",
            "name": "ID",
            "description": None,
            "fields": None,
        },
        {
            "kind": "SCALAR",
            "name": "Boolean",
            "description": None,
            "fields": None,
        },
    ],
    "directives": [],
}


def test_parse_extracts_query_type():
    parsed = parse(SAMPLE_INTROSPECTION)
    assert parsed.query_type == "Query"
    assert parsed.mutation_type == "Mutation"
    assert parsed.subscription_type is None


def test_parse_extracts_queries():
    parsed = parse(SAMPLE_INTROSPECTION)
    assert len(parsed.queries) == 2
    names = [q.name for q in parsed.queries]
    assert "user" in names
    assert "ping" in names


def test_parse_extracts_mutations():
    parsed = parse(SAMPLE_INTROSPECTION)
    assert len(parsed.mutations) == 1
    assert parsed.mutations[0].name == "deleteUser"


def test_parse_args():
    parsed = parse(SAMPLE_INTROSPECTION)
    user_op = [q for q in parsed.queries if q.name == "user"][0]
    assert len(user_op.args) == 1
    assert user_op.args[0].name == "id"
    assert user_op.args[0].type.kind == "NON_NULL"


def test_parse_skips_builtin_types():
    data = SAMPLE_INTROSPECTION.copy()
    data["types"] = data["types"] + [
        {"kind": "SCALAR", "name": "__Type", "description": None, "fields": None}
    ]
    parsed = parse(data)
    type_names = [t.name for t in parsed.types]
    assert "__Type" not in type_names


def test_parse_return_type():
    parsed = parse(SAMPLE_INTROSPECTION)
    user_op = [q for q in parsed.queries if q.name == "user"][0]
    assert user_op.return_type is not None
    assert user_op.return_type.name == "User"


def test_unwind_of_type_nested():
    from framework.gql.parser import _unwind_of_type
    ref = {
        "kind": "NON_NULL",
        "name": None,
        "ofType": {
            "kind": "LIST",
            "name": None,
            "ofType": {
                "kind": "NON_NULL",
                "name": None,
                "ofType": {
                    "kind": "SCALAR",
                    "name": "String",
                    "ofType": None,
                },
            },
        },
    }
    result = _unwind_of_type(ref)
    # NON_NULL(!) wrapping LIST([]) wrapping NON_NULL(!) wrapping SCALAR(String)
    assert result == "![]!String"
