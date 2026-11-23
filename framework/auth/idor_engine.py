from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

from framework.auth.vault import SessionVault
from framework.auth.replay_engine import ReplayEngine
from framework.auth.diff_engine import DiffResult
from framework.auth.parameter_extractor import ParameterExtractor
from framework.attack_graph import AttackGraph

logger = logging.getLogger(__name__)


@dataclass
class IDORResult:
    endpoint: str
    param_name: str
    param_value_a: str
    param_value_b: str
    profile_a: str
    profile_b: str
    diff: DiffResult = field(default_factory=DiffResult)
    confidence: float = 0.0
    verdict: str = "NO_IDOR"
    evidence: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "endpoint": self.endpoint,
            "param_name": self.param_name,
            "param_value_a": self.param_value_a,
            "param_value_b": self.param_value_b,
            "profile_a": self.profile_a,
            "profile_b": self.profile_b,
            "diff": self.diff.to_dict(),
            "confidence": self.confidence,
            "verdict": self.verdict,
            "evidence": self.evidence,
        }


class IDOREngine:
    def __init__(self, vault: SessionVault, replay_engine: ReplayEngine | None = None):
        self.vault = vault
        self.replay = replay_engine or ReplayEngine(vault)

    def build_profile_pairs(self) -> list[tuple[str, str]]:
        profiles = [p for p in self.vault.list_profiles() if p.is_valid]
        pairs: list[tuple[str, str]] = []
        for i in range(len(profiles)):
            for j in range(i + 1, len(profiles)):
                if profiles[i].profile_id != profiles[j].profile_id:
                    pairs.append((profiles[i].profile_id, profiles[j].profile_id))
        return pairs

    def test_cross_user(
        self,
        endpoint: str,
        param_name: str,
        value_user_a: str,
        profile_a: str,
        profile_b: str,
        method: str = "GET",
    ) -> IDORResult:
        result = IDORResult(
            endpoint=endpoint, param_name=param_name,
            param_value_a=value_user_a, param_value_b="",
            profile_a=profile_a, profile_b=profile_b,
        )

        try:
            original = self.replay.record_request(
                method=method, url=endpoint,
                profile_id=profile_a,
            )
            if original.response_status in (401, 403, 0):
                result.verdict = "AUTH_FAILED"
                result.confidence = 0.0
                return result

            overwrite = self.replay.replay_with_profile(
                original_request=original,
                target_profile_id=profile_b,
                param_overrides={param_name: value_user_a},
            )
            result.diff = overwrite.diff
            result.confidence = overwrite.diff.confidence
            result.param_value_b = value_user_a

            if overwrite.diff.verdict == "IDOR_LIKELY" and overwrite.diff.confidence >= 0.3:
                result.verdict = "IDOR_CONFIRMED"
                result.confidence = max(result.confidence, 0.75)
                result.evidence = [
                    {"text": f"User {profile_b} accessed object owned by {profile_a}", "source": "idor_engine"},
                    {"text": f"Changed fields: {', '.join(overwrite.diff.changed_fields[:5])}", "source": "diff_engine"},
                ]
            elif overwrite.diff.verdict == "AUTH_REQUIRED":
                result.verdict = "PROTECTED"
            else:
                result.verdict = "NO_IDOR"

        except Exception as e:
            logger.debug("IDOR test failed: %s", e)
            result.verdict = "ERROR"
            result.evidence = [{"text": str(e), "source": "idor_engine"}]

        return result

    def scan_endpoint(
        self,
        endpoint: str,
        param_names: list[str],
        profile_a: str,
        profile_b: str,
    ) -> list[IDORResult]:
        results: list[IDORResult] = []
        for param_name in param_names:
            r = self.test_cross_user(
                endpoint=endpoint, param_name=param_name,
                value_user_a="0", profile_a=profile_a, profile_b=profile_b,
            )
            results.append(r)
            if r.verdict == "IDOR_CONFIRMED":
                break
        return results

    def scan_attack_graph(
        self,
        graph: AttackGraph,
        profile_a: str,
        profile_b: str,
    ) -> list[IDORResult]:
        results: list[IDORResult] = []
        extractor = ParameterExtractor()
        candidates = extractor.get_idor_candidates(graph)
        logger.info("IDOREngine: %d candidates from graph", len(candidates))
        for url, param in candidates[:20]:  # limit to 20 to avoid excessive scanning
            r = self.test_cross_user(
                endpoint=url, param_name=param.name,
                value_user_a=param.value or "0",
                profile_a=profile_a, profile_b=profile_b,
            )
            results.append(r)
        confirmed = [r for r in results if r.verdict == "IDOR_CONFIRMED"]
        if confirmed:
            logger.info("IDOREngine: %d confirmed IDOR findings", len(confirmed))
        return results
