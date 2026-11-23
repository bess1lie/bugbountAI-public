from __future__ import annotations

import hashlib
import logging
from collections import defaultdict, deque
from typing import Any

logger = logging.getLogger(__name__)

from framework.planner.models import Subtask


class CycleError(Exception):
    pass


class DependencyError(Exception):
    pass


class DAGBuilder:
    def __init__(self) -> None:
        self._nodes: dict[str, Subtask] = {}
        self._edges: dict[str, list[str]] = defaultdict(list)
        self._reverse_edges: dict[str, list[str]] = defaultdict(list)

    def add_subtask(self, subtask: Subtask) -> None:
        self._nodes[subtask.subtask_id] = subtask

    def add_dependency(self, from_id: str, to_id: str) -> None:
        if from_id not in self._nodes:
            raise DependencyError(f"Source subtask {from_id} not found")
        if to_id not in self._nodes:
            raise DependencyError(f"Target subtask {to_id} not found")
        self._edges[from_id].append(to_id)
        self._reverse_edges[to_id].append(from_id)

    def detect_cycle(self) -> list[str]:
        WHITE, GRAY, BLACK = 0, 1, 2
        color: dict[str, int] = {nid: WHITE for nid in self._nodes}
        order: list[str] = []

        def dfs(node_id: str) -> bool:
            color[node_id] = GRAY
            for neighbor in self._edges.get(node_id, []):
                if color.get(neighbor) == GRAY:
                    return True
                if color.get(neighbor) == WHITE:
                    if dfs(neighbor):
                        return True
            color[node_id] = BLACK
            order.append(node_id)
            return False

        for nid in list(self._nodes.keys()):
            if color[nid] == WHITE:
                if dfs(nid):
                    return []

        return list(reversed(order))

    def topological_sort(self) -> list[Subtask]:
        sorted_ids = self.detect_cycle()
        logger.debug(f"DAG nodes: {len(self._nodes)}, edges: {len(self._edges)}, sorted_ids: {sorted_ids}")
        if not sorted_ids:
            if self._nodes and not self._edges:
                sorted_ids = list(self._nodes.keys())
                logger.debug(f"No edges, returning all nodes: {sorted_ids}")
            elif self._nodes:
                logger.debug("Cycle detected or sort failed")
                raise CycleError("DAG contains a cycle; cannot produce topological order")
        return [self._nodes[sid] for sid in sorted_ids]

    def get_dependency_chain_length(self, subtask_id: str) -> int:
        visited: set[str] = set()
        queue: deque[tuple[str, int]] = deque()
        queue.append((subtask_id, 0))
        max_depth = 0

        while queue:
            current, depth = queue.popleft()
            max_depth = max(max_depth, depth)
            if current in visited:
                continue
            visited.add(current)
            for dep in self._reverse_edges.get(current, []):
                queue.append((dep, depth + 1))

        return max_depth

    @staticmethod
    def make_params_hash(capability_id: str, target: str, params: dict[str, Any]) -> str:
        raw = f"{capability_id}:{target}:{sorted(params.items())}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]

    @staticmethod
    def build_for_recon(target: str, domain: str, asset_id: str) -> list[Subtask]:
        subtasks: list[Subtask] = []
        idx = 0

        subfinder = Subtask(
            subtask_id=f"recon_subfinder_{asset_id}",
            sequence_index=idx,
            capability_id="subdomain_enumeration",
            target_signature=target,
            expected_outputs=["subdomains"],
            completion_criteria=["subdomains discovered > 0 or timeout"],
            failure_conditions=["tool crashed", "timeout > 120s"],
            rollback_strategy="mark_asset_enumeration_failed",
        )

        subtasks.append(subfinder)
        idx += 1

        dnsx = Subtask(
            subtask_id=f"recon_dnsx_{asset_id}",
            sequence_index=idx,
            capability_id="dns_resolution",
            target_signature=target,
            expected_outputs=["resolved_ips"],
            completion_criteria=["dns resolution complete"],
            failure_conditions=["no resolvers", "timeout > 120s"],
            rollback_strategy="mark_dns_failed_continue",
        )

        subtasks.append(dnsx)
        idx += 1

        httpx = Subtask(
            subtask_id=f"recon_httpx_{asset_id}",
            sequence_index=idx,
            capability_id="http_probing",
            target_signature=target,
            expected_outputs=["live_urls", "technologies"],
            completion_criteria=["http probing complete"],
            failure_conditions=["all timeouts", "no live hosts"],
            rollback_strategy="mark_httpx_failed_continue",
        )

        subtasks.append(httpx)
        idx += 1

        katana = Subtask(
            subtask_id=f"recon_katana_{asset_id}",
            sequence_index=idx,
            capability_id="content_discovery",
            target_signature=target,
            expected_outputs=["endpoints", "paths"],
            completion_criteria=["crawl complete or depth reached"],
            failure_conditions=["crawl timeout", "no endpoints"],
            rollback_strategy="mark_crawl_failed_continue",
        )

        subtasks.append(katana)
        idx += 1

        ffuf = Subtask(
            subtask_id=f"recon_ffuf_{asset_id}",
            sequence_index=idx,
            capability_id="fuzzing",
            target_signature=target,
            expected_outputs=["directories", "files"],
            completion_criteria=["fuzz complete or wordlist exhausted"],
            failure_conditions=["no results", "timeout > 120s"],
            rollback_strategy="mark_fuzz_failed_continue",
        )

        subtasks.append(ffuf)

        return subtasks

    @staticmethod
    def build_for_gql(target: str, domain: str, asset_id: str) -> list[Subtask]:
        subtasks: list[Subtask] = []

        discover = Subtask(
            subtask_id=f"gql_discover_{asset_id}",
            sequence_index=0,
            capability_id="graphql_discovery",
            target_signature=target,
            expected_outputs=["endpoints"],
            completion_criteria=["discovery complete"],
            failure_conditions=["no endpoints found"],
            rollback_strategy="mark_gql_discovery_failed",
        )
        subtasks.append(discover)

        introspect = Subtask(
            subtask_id=f"gql_introspect_{asset_id}",
            sequence_index=1,
            capability_id="graphql_introspection",
            target_signature=target,
            expected_outputs=["schema"],
            completion_criteria=["introspection complete or partial"],
            failure_conditions=["introspection disabled"],
            rollback_strategy="mark_gql_introspect_failed_continue",
        )
        subtasks.append(introspect)

        risk = Subtask(
            subtask_id=f"gql_risk_{asset_id}",
            sequence_index=2,
            capability_id="graphql_risk_analysis",
            target_signature=target,
            expected_outputs=["risk_findings"],
            completion_criteria=["risk analysis complete"],
            failure_conditions=["no schema to analyze"],
            rollback_strategy="mark_gql_risk_skipped",
        )
        subtasks.append(risk)

        return subtasks

    @staticmethod
    def build_for_hypothesis(hypothesis_id: str, asset_id: str, target: str) -> list[Subtask]:
        subtasks: list[Subtask] = []

        gather = Subtask(
            subtask_id=f"hyp_evidence_{hypothesis_id}",
            sequence_index=0,
            capability_id="http_probing",
            target_signature=target,
            expected_outputs=["response_data"],
            completion_criteria=["http response received"],
            failure_conditions=["target unreachable"],
            rollback_strategy="mark_hypothesis_gather_failed",
        )

        subtasks.append(gather)

        verify = Subtask(
            subtask_id=f"hyp_verify_{hypothesis_id}",
            sequence_index=1,
            capability_id="fuzzing",
            target_signature=target,
            expected_outputs=["validation_results"],
            completion_criteria=["validation checks complete"],
            failure_conditions=["all checks failed"],
            rollback_strategy="mark_hypothesis_unverified",
        )

        subtasks.append(verify)

        return subtasks

    @staticmethod
    def build_minimal(target: str, domain: str, asset_id: str) -> list[Subtask]:
        """Minimal plan for imported targets — skip recon, go straight to analysis."""
        from framework.planner.models import Subtask
        return [
            Subtask(
                subtask_id=f"analysis_skip_recon_{asset_id}",
                sequence_index=0,
                capability_id="surface_analysis",
                target_signature=target,
                expected_outputs=["analysis_complete"],
                completion_criteria=["skip recon for imported target"],
                failure_conditions=[],
                rollback_strategy="skip",
            ),
        ]
