from __future__ import annotations

from framework.gql.parser import ArgType, Field, FieldArg, SchemaType
from framework.gql.variants import generate_variants, variants_to_json


TYPES_BY_NAME = {
    "Query": SchemaType(kind="OBJECT", name="Query", description=None,
        fields=[
            Field(name="hello", description=None,
                  args=[FieldArg(name="name", type=ArgType(kind="SCALAR", name="String", of_type="String"))],
                  return_type=ArgType(kind="SCALAR", name="String", of_type="String")),
        ]),
    "String": SchemaType(kind="SCALAR", name="String", description=None, fields=[]),
}

OPERATIONS = [
    {"type": "query", "name": "hello",
     "args_json": '[{"name": "name", "type": "String"}]',
     "return_type": "String"},
]


def test_generate_single_variant():
    variants = generate_variants(OPERATIONS, TYPES_BY_NAME, strategy="single", max_depth=3)
    assert len(variants) >= 1
    assert variants[0].operation_name == "hello"


def test_generate_combinations():
    variants = generate_variants(OPERATIONS, TYPES_BY_NAME, strategy="combinations", max_depth=3)
    types = {v.variant_type for v in variants}
    assert "alias" in types
    assert "arg_removal" in types
    assert "depth" in types


def test_generate_random():
    variants = generate_variants(OPERATIONS, TYPES_BY_NAME, strategy="random", max_depth=3)
    assert len(variants) <= 2
    assert len(variants) > 0


def test_variants_to_json():
    variants = generate_variants(OPERATIONS, TYPES_BY_NAME, strategy="single", max_depth=3)
    json_str = variants_to_json(variants)
    assert "hello" in json_str
    assert "variant_type" in json_str


def test_no_args_no_arg_removal():
    ops = [{"type": "query", "name": "ping",
            "args_json": '[]',
            "return_type": "String"}]
    variants = generate_variants(ops, TYPES_BY_NAME, strategy="combinations", max_depth=3)
    arg_removals = [v for v in variants if v.variant_type == "arg_removal"]
    assert len(arg_removals) == 0
