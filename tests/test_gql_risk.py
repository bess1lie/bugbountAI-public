from __future__ import annotations

from framework.gql.parser import Field, FieldArg, ArgType
from framework.gql.risk import classify_field, detect_idor_args, analyze_operations


def test_classify_field_critical():
    f = Field(name="deleteUser", description=None)
    assert classify_field(f) == "critical"


def test_classify_field_high():
    f = Field(name="adminPanel", description=None)
    assert classify_field(f) == "high"


def test_classify_field_medium():
    f = Field(name="updateProfile", description=None)
    assert classify_field(f) == "medium"


def test_classify_field_info():
    f = Field(name="getUsers", description=None)
    assert classify_field(f) == "info"


def test_classify_field_unknown_falls_back_to_info():
    f = Field(name="randomName", description=None)
    assert classify_field(f) == "info"


def test_detect_idor_args():
    f = Field(name="user", description=None,
              args=[
                  FieldArg(name="id", type=ArgType(kind="SCALAR", name="ID", of_type="ID")),
                  FieldArg(name="name", type=ArgType(kind="SCALAR", name="String", of_type="String")),
              ])
    found = detect_idor_args(f)
    assert "id" in found
    assert "name" not in found


def test_analyze_operations_skips_info_queries():
    queries = [
        Field(name="getUsers", description=None),  # info
        Field(name="deleteUser", description=None),  # critical
    ]
    findings = analyze_operations(queries, mutations=[])
    severities = [f.severity for f in findings]
    assert "info" not in severities
    assert "critical" in severities


def test_analyze_operations_mutations():
    mutations = [
        Field(name="updateEmail", description=None,
              args=[FieldArg(name="user_id", type=ArgType(kind="SCALAR", name="ID", of_type="ID"))]),
    ]
    findings = analyze_operations(queries=[], mutations=mutations)
    assert len(findings) == 1
    assert findings[0].severity == "medium"
    assert findings[0].detail is not None
    assert "user_id" in findings[0].detail


def test_analyze_operations_with_subscriptions():
    subs = [
        Field(name="deleteAccount", description=None),
    ]
    findings = analyze_operations(queries=[], mutations=[], subscriptions=subs)
    assert len(findings) == 1
    assert findings[0].severity == "critical"


def test_severity_order():
    queries = [
        Field(name="deleteAll", description=None),
        Field(name="getList", description=None),
        Field(name="updateItem", description=None),
    ]
    findings = analyze_operations(queries, mutations=[])
    severities = [f.severity for f in findings]
    assert severities == ["critical", "medium"]
