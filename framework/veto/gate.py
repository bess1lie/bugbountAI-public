from __future__ import annotations

import hashlib
import logging
import re
import statistics
from dataclasses import dataclass
from enum import Enum
from typing import Any

logger = logging.getLogger(__name__)


class FindingStage(str, Enum):
    DISCARD = "discard"
    SUSPECT = "suspect"
    VERIFIED = "verified"
    CONFIRMED = "confirmed"
    REPORTABLE = "reportable"


@dataclass
class EvidenceScore:
    signature: float = 0.0
    replay: float = 0.0
    baseline: float = 0.0
    diff: float = 0.0
    timing: float = 0.0
    historical: float = 0.0
    manual: float = 0.0

    @property
    def total(self) -> float:
        s = self.signature + self.replay + self.baseline + self.diff
        s += self.timing + self.historical + self.manual
        return min(100.0, s)

    def to_dict(self) -> dict[str, float]:
        return {
            "signature": self.signature,
            "replay": self.replay,
            "baseline": self.baseline,
            "diff": self.diff,
            "timing": self.timing,
            "historical": self.historical,
            "manual": self.manual,
            "total": self.total,
        }


_CSRF_PATTERN = re.compile(
    r'(?:"|\b)(?:csrf|csrf_token|csrfmiddlewaretoken|xsrf|xsrf_token|'
    r'authenticity_token|_token|nonce|cnonce|state|'
    r'jwts?|access_token|refresh_token|id_token|'
    r'timestamp|ts=\d+|time=\d+|'
    r'uuid|uid|guid|'
    r'trace[-_ ]?id|traceparent|tracestate|'
    r'session[-_ ]?id|sid|jsessionid|phpsessid|'
    r'\d{10,})\s*["\']?\s*[:=]\s*["\']?[a-zA-Z0-9_.\-+/=]+["\']?',
    re.IGNORECASE,
)

_UUID_PATTERN = re.compile(
    r'\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b',
    re.IGNORECASE,
)

_SSRF_HTML_PATTERNS: list[re.Pattern] = [
    re.compile(r"<!DOCTYPE\s+html", re.IGNORECASE),
    re.compile(r"<html[\s>]", re.IGNORECASE),
    re.compile(r"<head[\s>]", re.IGNORECASE),
    re.compile(r"<body[\s>]", re.IGNORECASE),
    re.compile(r"text/html", re.IGNORECASE),
]

_PRIVATE_NET_RE = re.compile(
    r"\b(?:"
    r"127\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3}"
    r"|169\.254\.\d{1,3}\.\d{1,3}"
    r"|::1"
    r"|fc[0-9a-f]{2}:|fd[0-9a-f]{2}:"
    r")\b",
    re.IGNORECASE,
)

_METADATA_IP_RE = re.compile(
    r"\b(?:169\.254\.169\.254|100\.\d{1,3}\.\d{1,3}\.\d{1,3})\b"
)

MANDATORY_FIELDS: list[str] = [
    "raw_request",
    "raw_response",
    "baseline_raw_request",
    "baseline_raw_response",
    "evidence",
    "timing",
    "headers",
    "cookies_used",
    "auth_profile",
]

DETECTION_TECHNIQUE_MAP: dict[str, list[str]] = {
    "sqli": ["error_based", "boolean_based", "time_based"],
    "xss": ["reflected", "dom", "stored"],
    "ssrf": ["dns", "http", "response_diff"],
    "ssti": ["reflected", "blind", "time_based"],
    "cmdi": ["output_based", "time_based", "blind"],
    "lfi": ["path_traversal", "error_based", "php_wrapper"],
    "open_redirect": ["location_header", "dom_based"],
}


def normalize_response(text: str) -> str:
    if not text:
        return ""
    cleaned = _CSRF_PATTERN.sub("__REDACTED__", text)
    cleaned = _UUID_PATTERN.sub("__UUID__", cleaned)
    cleaned = re.sub(r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", "__TIMESTAMP__", cleaned)
    return cleaned


def compute_median_mad(values: list[float]) -> tuple[float, float]:
    if not values:
        return 0.0, 0.0
    if len(values) == 1:
        return values[0], 0.0
    median = statistics.median(values)
    mad = statistics.median(abs(v - median) for v in values)
    return median, mad


def compute_dedup_key(vuln_result: dict[str, Any]) -> str:
    endpoint = vuln_result.get("target_url", "")
    vuln_type = vuln_result.get("vulnerability_type", "Unknown")
    raw = f"{endpoint}::{vuln_type}"
    return hashlib.sha256(raw.encode()).hexdigest()


class VetoGate:
    def __init__(self) -> None:
        self._last_score: EvidenceScore | None = None
        self._last_stage: FindingStage | None = None
        self._seen_findings: set[str] = set()
        self._stats: dict[str, Any] = {
            "total_evaluated": 0,
            "discard": 0,
            "suspect": 0,
            "verified": 0,
            "confirmed": 0,
            "reportable": 0,
            "dedup_skipped": 0,
            "replay_verified": 0,
            "replay_failed": 0,
            "cross_validated": 0,
            "evidence_integrity_failed": 0,
        }
        self._replay_log: list[dict[str, Any]] = []
        self._quality_log: list[dict[str, Any]] = []

    @property
    def last_score(self) -> EvidenceScore | None:
        return self._last_score

    @property
    def last_stage(self) -> FindingStage | None:
        return self._last_stage

    def evaluate(self, vuln_result: dict[str, Any]) -> FindingStage:
        dedup_key = compute_dedup_key(vuln_result)
        if dedup_key in self._seen_findings:
            self._stats["dedup_skipped"] += 1
            logger.debug(
                "VetoGate: dedup skip | endpoint=%s type=%s",
                vuln_result.get("target_url", ""),
                vuln_result.get("vulnerability_type", ""),
            )
            return FindingStage.DISCARD
        self._seen_findings.add(dedup_key)

        self._stats["total_evaluated"] += 1
        score = self._compute_evidence_score(vuln_result)

        missing = self._missing_evidence_fields(vuln_result)
        if missing:
            self._stats["evidence_integrity_failed"] += 1
            logger.debug("VetoGate: evidence integrity | missing=%s", missing)

        method_count = self._count_detection_methods(vuln_result)
        if method_count >= 2:
            vuln_result["cross_validated"] = True
            self._stats["cross_validated"] += 1
        else:
            vuln_result["cross_validated"] = False

        stage = self._determine_stage(score, vuln_result, missing, method_count)

        vuln_result["evidence_score"] = round(score.total, 1)
        vuln_result["evidence_breakdown"] = score.to_dict()
        vuln_result["finding_stage"] = stage.value
        vuln_result["confidence"] = round(min(0.95, score.total / 100.0), 2)
        vuln_result["detection_methods_count"] = method_count
        vuln_result["missing_evidence"] = missing

        stage = self._apply_ssrf_downgrade(stage, vuln_result)

        self._last_score = score
        self._last_stage = stage
        self._stats[stage.value] += 1
        vuln_result["finding_stage"] = stage.value

        self._quality_log.append({
            "target_url": vuln_result.get("target_url", ""),
            "vulnerability_type": vuln_result.get("vulnerability_type", ""),
            "stage": stage.value,
            "evidence_score": score.total,
            "confidence": vuln_result["confidence"],
            "cross_validated": vuln_result["cross_validated"],
            "detection_methods_count": method_count,
            "missing_evidence": missing,
        })

        logger.debug(
            "VetoGate: evaluate | stage=%s score=%.1f endpoint=%s type=%s "
            "methods=%d missing=%s",
            stage.value, score.total,
            vuln_result.get("target_url", ""),
            vuln_result.get("vulnerability_type", ""),
            method_count, missing,
        )
        return stage

    def apply_replay(self, vuln_result: dict[str, Any], replay_success: bool,
                     replay_result: dict[str, Any] | None = None) -> FindingStage:
        current_stage_str = vuln_result.get("finding_stage", "discard")
        try:
            current_stage = FindingStage(current_stage_str)
        except ValueError:
            current_stage = FindingStage.DISCARD

        if not replay_success:
            self._stats["replay_failed"] += 1
            downgrade = FindingStage.SUSPECT
            vuln_result["finding_stage"] = downgrade.value
            vuln_result["confidence"] = min(vuln_result.get("confidence", 0.5), 0.3)
            vuln_result["replay_verified"] = False
            logger.debug(
                "VetoGate: replay FAILED | endpoint=%s stage=%s->suspect",
                vuln_result.get("target_url", ""),
                current_stage_str,
            )
            self._replay_log.append({
                "target_url": vuln_result.get("target_url", ""),
                "vuln_type": vuln_result.get("vulnerability_type", ""),
                "success": False,
                "previous_stage": current_stage_str,
            })
            return downgrade

        self._stats["replay_verified"] += 1
        vuln_result["replay_verified"] = True
        if replay_result:
            vuln_result["replay_result"] = replay_result

        if current_stage == FindingStage.REPORTABLE:
            final_stage: FindingStage = current_stage
        elif current_stage == FindingStage.CONFIRMED:
            final_stage = current_stage
        elif current_stage == FindingStage.VERIFIED:
            final_stage = current_stage
        elif current_stage == FindingStage.SUSPECT:
            final_stage = FindingStage.VERIFIED if vuln_result.get("cross_validated") else FindingStage.SUSPECT
        else:
            final_stage = current_stage

        vuln_result["finding_stage"] = final_stage.value
        logger.debug(
            "VetoGate: replay OK | endpoint=%s stage=%s->%s",
            vuln_result.get("target_url", ""),
            current_stage_str, final_stage.value,
        )
        self._replay_log.append({
            "target_url": vuln_result.get("target_url", ""),
            "vuln_type": vuln_result.get("vulnerability_type", ""),
            "success": True,
            "previous_stage": current_stage_str,
        })
        return final_stage

    def generate_quality_report(self) -> dict[str, Any]:
        total = self._stats.get("total_evaluated", 0)
        verified_count = self._stats.get("verified", 0)
        confirmed_count = self._stats.get("confirmed", 0)
        reportable_count = self._stats.get("reportable", 0)

        adapter_stats: dict[str, dict[str, float]] = {}
        for entry in self._quality_log:
            vt = entry.get("vulnerability_type", "Unknown")
            if vt not in adapter_stats:
                adapter_stats[vt] = {"count": 0, "score_sum": 0.0, "verified": 0, "suspect": 0}
            adapter_stats[vt]["count"] += 1
            adapter_stats[vt]["score_sum"] += entry.get("evidence_score", 0)
            if entry.get("stage") == "verified":
                adapter_stats[vt]["verified"] += 1
            elif entry.get("stage") == "suspect":
                adapter_stats[vt]["suspect"] += 1

        top_fp_adapter = ""
        top_verified_adapter = ""
        max_fp_rate = 0.0
        max_verified_rate = 0.0
        for vt, st in adapter_stats.items():
            if st["count"] > 0:
                fp_rate = st["suspect"] / st["count"]
                vr_rate = st["verified"] / st["count"]
                if fp_rate > max_fp_rate:
                    max_fp_rate = fp_rate
                    top_fp_adapter = vt
                if vr_rate > max_verified_rate:
                    max_verified_rate = vr_rate
                    top_verified_adapter = vt

        scores = [e.get("evidence_score", 0) for e in self._quality_log]
        confs = [e.get("confidence", 0) for e in self._quality_log]
        avg_score = statistics.mean(scores) if scores else 0.0
        avg_conf = statistics.mean(confs) if confs else 0.0

        replay_total = self._stats.get("replay_verified", 0) + self._stats.get("replay_failed", 0)
        replay_success_rate = (self._stats.get("replay_verified", 0) / replay_total) if replay_total > 0 else 0.0

        report = {
            "total_findings": total,
            "discarded": self._stats.get("discard", 0),
            "suspect": self._stats.get("suspect", 0),
            "verified": verified_count,
            "confirmed": confirmed_count,
            "reportable": reportable_count,
            "duplicates": self._stats.get("dedup_skipped", 0),
            "average_evidence_score": round(avg_score, 2),
            "average_confidence": round(avg_conf, 2),
            "average_replay_success": round(replay_success_rate, 2),
            "top_false_positive_adapter": top_fp_adapter,
            "top_verified_adapter": top_verified_adapter,
            "cross_validated_count": self._stats.get("cross_validated", 0),
            "evidence_integrity_failed": self._stats.get("evidence_integrity_failed", 0),
        }
        return report

    def get_stats(self) -> dict[str, Any]:
        return dict(self._stats)

    def reset(self) -> None:
        self._last_score = None
        self._last_stage = None
        self._seen_findings.clear()
        self._replay_log.clear()
        self._quality_log.clear()
        self._stats = {
            "total_evaluated": 0,
            "discard": 0,
            "suspect": 0,
            "verified": 0,
            "confirmed": 0,
            "reportable": 0,
            "dedup_skipped": 0,
            "replay_verified": 0,
            "replay_failed": 0,
            "cross_validated": 0,
            "evidence_integrity_failed": 0,
        }

    def _compute_evidence_score(self, vuln_result: dict[str, Any]) -> EvidenceScore:
        sig = self._score_signature(vuln_result)
        rep = self._score_replay(vuln_result)
        base = self._score_baseline(vuln_result)
        df = self._score_diff(vuln_result)
        tim = self._score_timing(vuln_result)
        hist = self._score_historical(vuln_result)
        manual = self._score_manual(vuln_result)
        return EvidenceScore(
            signature=sig,
            replay=rep,
            baseline=base,
            diff=df,
            timing=tim,
            historical=hist,
            manual=manual,
        )

    def _score_signature(self, vr: dict[str, Any]) -> float:
        raw_evidence = vr.get("evidence", "") or ""
        if isinstance(raw_evidence, list):
            evidence = " ".join(e.get("pattern", str(e)) for e in raw_evidence if isinstance(e, dict))
            if not evidence:
                evidence = " ".join(str(e) for e in raw_evidence)
        else:
            evidence = str(raw_evidence)
        raw_resp = vr.get("raw_response", "") or ""
        markers = vr.get("match_markers", []) or []

        if not evidence.strip() and not raw_resp.strip():
            return 0.0

        points = 0.0
        if evidence.strip():
            points += 12.0
        if markers:
            points += 7.0
        if "SQL" in evidence or "error" in evidence.lower():
            points += 3.0
        if raw_resp.strip():
            points += 3.0
        return min(25.0, points)

    def _score_replay(self, vr: dict[str, Any]) -> float:
        req = vr.get("raw_request", "") or ""
        resp = vr.get("raw_response", "") or ""
        is_duplicate = vr.get("duplicate", False)

        if not req.strip() and not resp.strip():
            return 0.0
        if is_duplicate:
            return 5.0
        points = 0.0
        if req.strip():
            points += 7.0
        if resp.strip():
            points += 7.0
        points += 6.0 if req.strip() and resp.strip() else 0
        return min(20.0, points)

    def _score_baseline(self, vr: dict[str, Any]) -> float:
        bl_req = vr.get("baseline_raw_request", "") or ""
        bl_resp = vr.get("baseline_raw_response", "") or ""
        if not bl_req.strip() and not bl_resp.strip():
            return 0.0
        points = 0.0
        if bl_req.strip():
            points += 5.0
        if bl_resp.strip():
            points += 5.0
        return points

    def _score_diff(self, vr: dict[str, Any]) -> float:
        raw = vr.get("raw_response", "") or ""
        baseline = vr.get("baseline_raw_response", "") or ""
        if not raw.strip() or not baseline.strip():
            return 0.0
        normalized_raw = normalize_response(raw)
        normalized_base = normalize_response(baseline)
        if normalized_raw == normalized_base:
            return 0.0
        len_raw = len(normalized_raw)
        len_base = len(normalized_base)
        if len_base == 0:
            return 0.0
        ratio = abs(len_raw - len_base) / max(len_base, 1)
        if ratio > 0.10:
            return 15.0
        elif ratio > 0.05:
            return 10.0
        elif ratio > 0.01:
            return 5.0
        return 0.0

    def _score_timing(self, vr: dict[str, Any]) -> float:
        timing = vr.get("timing", {}) or {}
        baseline_times: list[float] = timing.get("baseline_ms", []) if isinstance(timing, dict) else (vr.get("baseline_timing_ms", []) or [])
        payload_times: list[float] = timing.get("exploit_ms", []) if isinstance(timing, dict) else (vr.get("payload_timing_ms", []) or [])
        if not baseline_times or not payload_times:
            return 0.0
        median_base, mad_base = compute_median_mad(baseline_times)
        median_pay, mad_pay = compute_median_mad(payload_times)
        if mad_base == 0 and median_base == 0:
            return 0.0
        threshold = 3.0 * (mad_base if mad_base > 0 else (median_base * 0.1 + 1))
        diff = abs(median_pay - median_base)
        if diff > threshold:
            return 10.0
        elif diff > threshold * 0.5:
            return 5.0
        return 0.0

    def _score_historical(self, vr: dict[str, Any]) -> float:
        _ = vr
        return 0.0

    def _score_manual(self, vr: dict[str, Any]) -> float:
        human_reviewed = vr.get("human_reviewed", False)
        return 5.0 if human_reviewed else 0.0

    def _missing_evidence_fields(self, vr: dict[str, Any]) -> list[str]:
        missing: list[str] = []
        for field in MANDATORY_FIELDS:
            val = vr.get(field)
            if val is None:
                missing.append(field)
            elif isinstance(val, str) and not val.strip():
                missing.append(field)
            elif isinstance(val, (list, dict)) and not val:
                missing.append(field)
        return missing

    def _count_detection_methods(self, vr: dict[str, Any]) -> int:
        evidence_list = vr.get("evidence", []) or []
        if isinstance(evidence_list, str):
            return 1 if evidence_list.strip() else 0
        if not isinstance(evidence_list, list):
            return 0
        types_seen: set[str] = set()
        for ev in evidence_list:
            ev_type = ev.get("type", "") if isinstance(ev, dict) else ""
            if ev_type:
                types_seen.add(ev_type)
        count = len(types_seen)
        markers = vr.get("match_markers", []) or []
        if markers:
            count = max(count, 1)
        if count < 1 and vr.get("evidence", ""):
            count = 1
        return count

    def _determine_stage(
        self, score: EvidenceScore, vuln_result: dict[str, Any],
        missing_fields: list[str], method_count: int,
    ) -> FindingStage:
        total = score.total
        has_raw = bool(
            (vuln_result.get("raw_request") or "").strip()
            and (vuln_result.get("raw_response") or "").strip()
        )
        raw_evidence = vuln_result.get("evidence") or ""
        if isinstance(raw_evidence, list):
            has_evidence = len(raw_evidence) > 0
        else:
            has_evidence = bool(str(raw_evidence).strip())

        if total < 10:
            return FindingStage.DISCARD
        if not has_raw or not has_evidence:
            return FindingStage.SUSPECT
        if missing_fields:
            return FindingStage.SUSPECT
        if method_count < 2:
            if total < 50:
                return FindingStage.SUSPECT
            return FindingStage.VERIFIED
        if total < 50:
            return FindingStage.SUSPECT
        if total < 75:
            return FindingStage.VERIFIED
        if total < 90:
            return FindingStage.CONFIRMED
        return FindingStage.REPORTABLE

    def _apply_ssrf_downgrade(self, stage: FindingStage, vr: dict[str, Any]) -> FindingStage:
        if not self._is_ssrf(vr):
            return stage
        has_html = any(
            p.search(vr.get("raw_response", "") or "")
            for p in _SSRF_HTML_PATTERNS
        )
        if not has_html:
            return stage
        logger.debug(
            "VetoGate: SSRF html-only signal, downgrading | endpoint=%s",
            vr.get("target_url", ""),
        )
        vr["confidence"] = min(vr.get("confidence", 0.5), 0.3)
        if stage in (FindingStage.REPORTABLE, FindingStage.CONFIRMED, FindingStage.VERIFIED):
            return FindingStage.SUSPECT
        return stage

    def _is_ssrf(self, vr: dict[str, Any]) -> bool:
        vt = (vr.get("vulnerability_type") or "").upper()
        if "SSRF" not in vt:
            return False
        resp = vr.get("raw_response", "") or ""
        if _METADATA_IP_RE.search(resp):
            return False
        if _PRIVATE_NET_RE.search(resp):
            return False
        if re.search(r"\b(?:EC2|metadata\.google\.internal|169\.254\.169\.254)\b", resp, re.IGNORECASE):
            return False
        return True
