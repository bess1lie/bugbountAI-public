#!/usr/bin/env python3
"""Analyze soak telemetry JSON and print profiling recommendations.

Usage:
    python scripts/analyze_profile.py soak_telemetry.json
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any


def load_telemetry(path: str) -> list[dict[str, Any]]:
    with open(path) as f:
        return json.load(f)


def analyze(records: list[dict[str, Any]]) -> dict[str, Any]:
    if not records:
        return {"error": "No records"}

    # Extract stage profiles
    all_stages: dict[str, list[dict[str, Any]]] = {}

    for record in records:
        profile = record.get("profile", {})
        if "stages" in profile:
            for stage in profile["stages"]:
                name = stage["stage"]
                if name not in all_stages:
                    all_stages[name] = []
                all_stages[name].append(stage)

    # Average stage times
    stage_analysis = {}
    for name, stages in all_stages.items():
        avg_ms = sum(s["avg_ms"] for s in stages) / len(stages)
        total_ms = sum(s["total_ms"] for s in stages)
        pct = [s["pct"] for s in stages]
        stage_analysis[name] = {
            "avg_ms": round(avg_ms, 1),
            "total_ms": round(total_ms / len(stages), 1),
            "avg_pct": round(sum(pct) / len(pct), 1),
            "calls": stages[0]["calls"],
        }

    # Top time consumers
    top_stages = sorted(stage_analysis.items(), key=lambda x: x[1]["avg_ms"], reverse=True)

    # Memory trend
    rss_values = [r.get("memory", {}).get("rss_mb", 0) for r in records]
    graph_nodes = [r.get("graph", {}).get("nodes", 0) for r in records]
    hyps = [r.get("hypotheses", {}).get("total", 0) for r in records]

    # Growth rate
    if len(graph_nodes) > 1:
        node_growth = (graph_nodes[-1] - graph_nodes[0]) / len(graph_nodes)
        rss_growth = (rss_values[-1] - rss_values[0]) / len(rss_values) if rss_values else 0
    else:
        node_growth = 0
        rss_growth = 0

    # Recommendations
    recommendations: list[str] = []

    top3 = top_stages[:3]
    if any(s[0] == "vuln_tests" for s in top3):
        recommendations.append(
            f"vuln_tests is the bottleneck ({[s[1]['avg_ms'] for s in top3 if s[0]=='vuln_tests']}ms avg). "
            "Try VULN_MAX_WORKERS=8 or VULN_MAX_TARGETS=3."
        )

    if any(s[0] == "intelligence_chain" for s in top3):
        recommendations.append(
            "intelligence_chain is slow. Cache technology assessments between cycles "
            "(only re-run if graph changed significantly)."
        )

    if any(s[0] == "hg_from_graph" for s in top3) or any(s[0] == "hg_from_graph_2" for s in top3):
        recommendations.append(
            "from_graph called twice per cycle. Memoize results or merge the two calls."
        )

    if rss_growth > 1.0:
        recommendations.append(
            f"Memory leak suspected: RSS grows by {rss_growth:.1f}MB per cycle. "
            "Check for accumulating references in _soak_log, profiler.snapshots, or _hypothesis_state."
        )

    if node_growth > 50:
        recommendations.append(
            f"AttackGraph grows fast: +{node_growth:.1f} nodes/cycle. "
            "Consider more aggressive pruning or reducing max_nodes."
        )

    if graph_nodes and max(graph_nodes) > 9000:
        recommendations.append(
            f"AttackGraph approaching max_nodes ({max(graph_nodes)}/{10000}). "
            "Auto-prune will kick in. Adjust max_nodes if needed."
        )

    if not recommendations:
        recommendations.append("No critical issues detected. Performance looks healthy.")

    return {
        "records_analyzed": len(records),
        "stage_breakdown": [{"stage": k, **v} for k, v in stage_analysis.items()],
        "memory": {
            "rss_start_mb": round(rss_values[0], 1) if rss_values else 0,
            "rss_end_mb": round(rss_values[-1], 1) if rss_values else 0,
            "rss_growth_per_cycle": round(rss_growth, 3),
        },
        "graph": {
            "nodes_start": graph_nodes[0] if graph_nodes else 0,
            "nodes_end": graph_nodes[-1] if graph_nodes else 0,
            "growth_per_cycle": round(node_growth, 1),
        },
        "hypotheses": {
            "start": hyps[0] if hyps else 0,
            "end": hyps[-1] if hyps else 0,
        },
        "recommendations": recommendations,
    }


def print_report(analysis: dict[str, Any]) -> None:
    print("\n" + "=" * 70)
    print(" PROFILING ANALYSIS  |  %d records analyzed" % analysis["records_analyzed"])
    print("=" * 70)

    # Stage breakdown
    print(f"\n{'Stage':<35} {'Avg ms':>8} {'Avg %':>7} {'Total ms':>9}")
    print("-" * 65)
    for s in sorted(analysis["stage_breakdown"], key=lambda x: x["avg_ms"], reverse=True):
        print(f"{s['stage']:<35} {s['avg_ms']:>8} {s['avg_pct']:>7} {s['total_ms']:>9}")

    # Memory
    print(f"\nMemory: {analysis['memory']['rss_start_mb']} → {analysis['memory']['rss_end_mb']} MB "
          f"(+{analysis['memory']['rss_growth_per_cycle']} MB/cycle)")

    # Graph
    print(f"Graph:   {analysis['graph']['nodes_start']} → {analysis['graph']['nodes_end']} nodes "
          f"(+{analysis['graph']['growth_per_cycle']} nodes/cycle)")

    # Hypotheses
    print(f"Hyps:    {analysis['hypotheses']['start']} → {analysis['hypotheses']['end']}")

    # Recommendations
    print(f"\n{'─' * 60}")
    print(" RECOMMENDATIONS")
    print("─" * 60)
    for i, rec in enumerate(analysis["recommendations"], 1):
        print(f" {i}. {rec}")

    print("=" * 70)


def main() -> int:
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <telemetry.json>")
        return 1

    path = sys.argv[1]
    if not Path(path).exists():
        print(f"File not found: {path}")
        return 1

    records = load_telemetry(path)
    analysis = analyze(records)
    print_report(analysis)

    # Also write JSON analysis
    out_path = Path(path).with_suffix(".analysis.json")
    with open(out_path, "w") as f:
        json.dump(analysis, f, indent=2)
    print(f"\nAnalysis also written to {out_path}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
