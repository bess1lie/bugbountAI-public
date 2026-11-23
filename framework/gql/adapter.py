from __future__ import annotations

import json
from typing import Any

from framework.core.adapter_base import Adapter, AdapterResult
from framework.governance.request_guard import OutOfScopeError, guarded_httpx_client
from framework.gql.introspection import (
    IntrospectionStatus,
    run_introspection,
)
from framework.gql.parser import parse
from framework.gql.risk import analyze_operations
from framework.gql.variants import generate_variants, variants_to_json


class GraphQLAdapter(Adapter):
    capability_id = "graphql_introspection"
    tool_name = "graphql"
    description = "GraphQL introspection, schema parsing, risk analysis, and variant generation"

    def __init__(self, artifacts_dir: str = "workspace/artifacts"):
        super().__init__(artifacts_dir)

    def build_cmd(self, target: str, **kwargs: Any) -> list[str]:
        return ["graphql", target]

    def run(self, target: str, timeout: int = 30, **kwargs: Any) -> AdapterResult:
        import time

        if not self.validate_target(target):
            return AdapterResult(success=False, error=f"Invalid target: {target}")

        auth_header = kwargs.get("auth_header")
        max_depth = kwargs.get("max_depth", 4)
        strategy = kwargs.get("variant_strategy", "single")
        variant_depth = kwargs.get("variant_depth", 3)

        run_id = self._run_id()
        start = time.monotonic()

        client = guarded_httpx_client(timeout=timeout, follow_redirects=True)

        try:
            intro_result = run_introspection(
                url=target,
                http_client=client,
                auth_header=auth_header,
                timeout=timeout,
                max_depth=max_depth,
            )

            if intro_result.status != IntrospectionStatus.ENABLED:
                elapsed = time.monotonic() - start
                return AdapterResult(
                    success=True,
                    data=[{
                        "phase": "introspection",
                        "status": intro_result.status.value,
                        "status_code": intro_result.status_code,
                        "error": intro_result.error,
                    }],
                    artifact_path=self.save_artifact(
                        target,
                        json.dumps({"introspection_status": intro_result.status.value, "error": intro_result.error}),
                        run_id,
                    ),
                    duration_seconds=elapsed,
                )

            if intro_result.data is None:
                return AdapterResult(success=False, error="Introspection enabled but no data returned")
                
            schema = parse(intro_result.data)
            types_by_name = {t.name: t for t in schema.types}

            operations_as_dicts = [
                {"type": "query", "name": f.name, "args_json": _args_to_json(f.args),
                 "return_type": f.return_type.name if f.return_type else None, "description": f.description}
                for f in schema.queries
            ] + [
                {"type": "mutation", "name": f.name, "args_json": _args_to_json(f.args),
                 "return_type": f.return_type.name if f.return_type else None, "description": f.description}
                for f in schema.mutations
            ]

            risk_findings = analyze_operations(
                queries=schema.queries,
                mutations=schema.mutations,
                subscriptions=schema.subscriptions or None,
            )

            variants = generate_variants(
                operations=operations_as_dicts,
                types_by_name=types_by_name,
                strategy=strategy,
                max_depth=variant_depth,
            )

            data = {
                "introspection": {
                    "status": intro_result.status.value,
                    "status_code": intro_result.status_code,
                },
                "schema_summary": {
                    "query_type": schema.query_type,
                    "mutation_type": schema.mutation_type,
                    "subscription_type": schema.subscription_type,
                    "types_count": len(schema.types),
                    "queries_count": len(schema.queries),
                    "mutations_count": len(schema.mutations),
                    "subscriptions_count": len(schema.subscriptions or []),
                },
                "operations": [
                    {"type": "query", "name": f.name, "args": _args_to_json(f.args),
                     "return_type": f.return_type.name if f.return_type else None}
                    for f in schema.queries
                ] + [
                    {"type": "mutation", "name": f.name, "args": _args_to_json(f.args),
                     "return_type": f.return_type.name if f.return_type else None}
                    for f in schema.mutations
                ],
                "risk_findings": [
                    {
                        "severity": rf.severity,
                        "category": rf.category,
                        "operation_type": rf.operation_type,
                        "operation_name": rf.operation_name,
                        "detail": rf.detail,
                    }
                    for rf in risk_findings
                ],
                "variants": json.loads(variants_to_json(variants)),
            }

            elapsed = time.monotonic() - start
            artifact_path = self.save_artifact(target, json.dumps(data, indent=2), run_id)

            return AdapterResult(
                success=True,
                data=[data],
                artifact_path=artifact_path,
                duration_seconds=elapsed,
            )

        except OutOfScopeError as exc:
            elapsed = time.monotonic() - start
            return AdapterResult(
                success=False,
                error=f"Scope violation: {exc}",
                duration_seconds=elapsed,
            )
        except Exception as exc:
            elapsed = time.monotonic() - start
            return AdapterResult(
                success=False,
                error=f"GraphQL scan failed: {exc}",
                duration_seconds=elapsed,
            )
        finally:
            client.close()

    def validate_target(self, target: str) -> bool:
        return target.startswith(("http://", "https://"))

    @staticmethod
    def _run_id() -> str:
        from datetime import datetime, timezone
        return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _args_to_json(args: list) -> str:
    return json.dumps([{"name": a.name, "type": a.type.name or a.type.of_type or ""} for a in args])
