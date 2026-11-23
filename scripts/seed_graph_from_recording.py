"""Load session recording, extract domains/endpoints/GraphQL queries, output seed_data.json."""

import json
import re
import sys
from pathlib import Path
from urllib.parse import urlparse, parse_qs

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from framework.paths import get_sessions_dir

RECORDING = get_sessions_dir() / "hubspot_user_20260709T084208.json"
OUTPUT = get_sessions_dir() / "seed_data.json"

ALLOWED_DOMAIN_PATTERNS = [
    re.compile(r"^.+\.hubspot\.com$"),
    re.compile(r"^.+\.hubapi\.com$"),
    re.compile(r"^hubspot\.net$"),
    re.compile(r"^.+\.hubspot\.net$"),
    re.compile(r"^chatspot\.ai$"),
    re.compile(r"^.+\.chatspot\.ai$"),
    re.compile(r"^.+\.hubspotemail\.net$"),
    re.compile(r"^.+\.hubspotpagebuilder\.com$"),
    re.compile(r"^.+\.hubspotpagebuilder\.eu$"),
    re.compile(r"^.+\.hs-sites\.com$"),
    re.compile(r"^.+\.hs-sites-eu1\.com$"),
]

STATIC_EXTENSIONS = {".js", ".css", ".png", ".jpg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf"}


def is_allowed_domain(domain: str) -> bool:
    return any(p.match(domain) for p in ALLOWED_DOMAIN_PATTERNS)


def is_static_asset(path: str) -> bool:
    ext = Path(path.split("?")[0]).suffix.lower()
    return ext in STATIC_EXTENSIONS


def extract_params(url: str) -> list[str]:
    parsed = urlparse(url)
    return sorted(parse_qs(parsed.query).keys())


def main():
    data = json.loads(RECORDING.read_text())

    domains: set[str] = set()
    seen_endpoint_keys: set[tuple[str, str]] = set()
    endpoints: list[dict] = []
    graphql_queries: list[dict] = []

    for exchange in data.get("exchanges", []):
        domain = exchange.get("domain", "")
        if not is_allowed_domain(domain):
            continue

        path = exchange.get("path", "")
        if is_static_asset(path):
            continue

        req = exchange.get("request", {})
        url = req.get("url", "")
        method = req.get("method", "GET")
        gql_query = req.get("graphql_query")
        gql_vars = req.get("graphql_variables")

        domains.add(domain)

        endpoint_key = (url.split("?")[0], method)
        if endpoint_key not in seen_endpoint_keys:
            seen_endpoint_keys.add(endpoint_key)
            params = extract_params(url)
            entry: dict = {
                "url": url.split("?")[0],
                "method": method,
                "headers": req.get("headers", {}),
                "body": req.get("body"),
                "cookies": req.get("headers", {}).get("Cookie", ""),
            }
            if params:
                entry["params"] = params
            endpoints.append(entry)

        if gql_query:
            gql_entry = {"url": url, "query": gql_query}
            if gql_vars:
                gql_entry["variables"] = gql_vars
            graphql_queries.append(gql_entry)

    # Also include top-level graphql_queries if present
    for gql in data.get("graphql_queries", []):
        url = gql.get("url", "")
        if not any(q["url"] == url and q.get("query", "")[:80] == gql.get("query", "")[:80] for q in graphql_queries):
            entry = {"url": url, "query": gql.get("query", "")}
            if gql.get("variables"):
                entry["variables"] = gql["variables"]
            graphql_queries.append(entry)

    output = {
        "domains": sorted(domains),
        "endpoints": endpoints,
        "graphql_queries": graphql_queries,
    }

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(output, indent=2))
    print(f"Domains: {len(output['domains'])}")
    print(f"Endpoints: {len(output['endpoints'])}")
    print(f"GraphQL queries: {len(output['graphql_queries'])}")
    print(f"Output written to {OUTPUT}")


if __name__ == "__main__":
    main()
