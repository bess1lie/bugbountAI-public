"""Adapted from GQLHunter v0.2.0 — sync version."""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlparse

import httpx

from framework.governance.request_guard import (
    OutOfScopeError,
    guard_httpx_client,
    guarded_httpx_client,
)


COMMON_PATHS = [
    "/graphql",
    "/api/graphql",
    "/gql",
    "/graphql/v1",
    "/graphql-api",
    "/query",
    "/v1/graphql",
    "/v2/graphql",
    "/v3/graphql",
    "/api/v1/graphql",
    "/api/v2/graphql",
    "/api/query",
    "/explorer",
    "/graphiql",
    "/graphql/explorer",
    "/graphql/graphiql",
    "/playground",
    "/graphql/playground",
]


@dataclass
class DiscoveredEndpoint:
    url: str
    status_code: int
    content_type: str | None
    response_preview: str | None


def discover_endpoints(
    target: str,
    http_client: httpx.Client | None = None,
    extra_paths: list[str] | None = None,
    timeout: float = 10.0,
) -> list[DiscoveredEndpoint]:
    parsed = urlparse(target)
    base = f"{parsed.scheme}://{parsed.netloc}"
    client = http_client or guarded_httpx_client(timeout=timeout, follow_redirects=True)
    guard_httpx_client(client)

    paths = COMMON_PATHS + (extra_paths or [])
    results: list[DiscoveredEndpoint] = []

    for path in paths:
        url = f"{base}{path}"

        try:
            resp = client.get(url, timeout=timeout)
        except OutOfScopeError:
            raise
        except Exception:
            continue

        preview = None
        if resp.text:
            preview = resp.text[:200]

        results.append(
            DiscoveredEndpoint(
                url=url,
                status_code=resp.status_code,
                content_type=resp.headers.get("content-type"),
                response_preview=preview,
            )
        )

    return results
