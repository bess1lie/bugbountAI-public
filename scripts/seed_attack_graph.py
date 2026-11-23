"""
Seed the attack graph with endpoints from session recording.
Usage: python scripts/seed_attack_graph.py [--recording session_recordings/seed_data.json]
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from framework.paths import get_sessions_dir
from framework.attack_graph import AttackGraph, AttackGraphBuilder
from framework.state_manager.manager import StateManager
from framework.state_manager.models import Role


def seed_from_recording(
    recording_path: str | None = None,
    graph: AttackGraph | None = None,
) -> AttackGraph:
    path = Path(recording_path) if recording_path is not None else get_sessions_dir() / "seed_data.json"
    data = json.loads(path.read_text())
    g = graph or AttackGraph()
    builder = AttackGraphBuilder()

    domains = data.get("domains", [])
    endpoints = data.get("endpoints", [])

    for domain in domains:
        url = f"https://{domain}"
        g.add_node(f"domain:{domain}", domain, "domain")
        g.add_node(
            f"subdomain:{domain}",
            domain,
            "subdomain",
            domain=domain,
            source="session_recording",
        )
        g.add_node(
            f"url:{url}",
            url,
            "url",
            status_code=200,
            source="session_recording",
        )

    for ep in endpoints:
        url = ep["url"]
        method = ep.get("method", "GET")
        params = ep.get("params", [])
        node_id = f"endpoint:{url}"
        g.add_node(
            node_id,
            url,
            "endpoint",
            method=method,
            params=params,
            original_headers=ep.get("headers", {}),
            original_body=ep.get("body"),
            original_cookies=ep.get("cookies", ""),
            source="session_recording",
        )
        domain = url.split("//")[-1].split("/")[0]
        g.add_edge(
            source_id=f"url:https://{domain}",
            target_id=node_id,
            edge_type="discovered",
        )

    gql_queries = data.get("graphql_queries", [])
    for q in gql_queries:
        url = q["url"]
        query = q.get("query", "")[:200]
        node_id = f"graphql:{url}"
        g.add_node(
            node_id,
            url,
            "graphql_endpoint",
            method="POST",
            graphql_query=query,
            source="session_recording",
        )
        domain = url.split("//")[-1].split("/")[0]
        g.add_edge(
            source_id=f"url:https://{domain}",
            target_id=node_id,
            edge_type="graphql",
        )

    print(f"Seeded graph: {len(g.nodes)} nodes, {len(g.edges)} edges")
    print(f"  {len(domains)} domains")
    print(f"  {len(endpoints)} endpoints")
    print(f"  {len(gql_queries)} GraphQL queries")
    return g


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--recording", default=None, help="Seed JSON (default: data-home session seed)")
    args = parser.parse_args()

    g = seed_from_recording(args.recording)
    g.export_json(Path("attack_graph.json"))
    print("Attack graph exported to attack_graph.json")
