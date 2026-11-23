from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Any

import requests

from framework.governance.egress_guard import GuardedHTTPAdapter
from framework.veto.gate import compute_median_mad, normalize_response

logger = logging.getLogger(__name__)

_REPLAY_SAMPLES: int = 3


@dataclass
class ReplayResult:
    baseline_times: list[float] = field(default_factory=list)
    exploit_times: list[float] = field(default_factory=list)
    baseline_responses: list[str] = field(default_factory=list)
    exploit_responses: list[str] = field(default_factory=list)
    baseline_statuses: list[int] = field(default_factory=list)
    exploit_statuses: list[int] = field(default_factory=list)
    consistent: bool = False
    timing_anomaly: bool = False
    response_differs: bool = False
    median_baseline_time: float = 0.0
    median_exploit_time: float = 0.0
    mad_baseline_time: float = 0.0
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "baseline_times": self.baseline_times,
            "exploit_times": self.exploit_times,
            "consistent": self.consistent,
            "timing_anomaly": self.timing_anomaly,
            "response_differs": self.response_differs,
            "median_baseline_time": self.median_baseline_time,
            "median_exploit_time": self.median_exploit_time,
            "mad_baseline_time": self.mad_baseline_time,
            "error": self.error,
        }


class ReplayVerifier:
    def __init__(self, timeout: int = 30, session_vault: Any = None):
        self._timeout = timeout
        self._vault = session_vault
        self._session = requests.Session()
        # Публичная сборка: каждый replay-запрос проходит scope/IP guard.
        self._session.mount("http://", GuardedHTTPAdapter.create())
        self._session.mount("https://", GuardedHTTPAdapter.create())
        self._session.headers.update({
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "Accept": "*/*",
        })
        self._stats: dict[str, int | float] = {
            "total_replays": 0,
            "consistent": 0,
            "timing_anomalies": 0,
            "response_diffs": 0,
        }

    def verify(self, finding: dict[str, Any]) -> ReplayResult:
        self._stats["total_replays"] += 1
        target_url = finding.get("target_url", "")
        if not target_url:
            return ReplayResult(error="no target_url")

        if self._vault:
            try:
                from urllib.parse import urlparse
                domain = urlparse(target_url).hostname or ""
                if domain:
                    auth = self._vault.get_auth_headers(domain)
                    for k, v in auth.items():
                        self._session.headers[k] = v
            except Exception:
                pass

        method = finding.get("method", "GET")
        payload = finding.get("payload", "")
        parameter = finding.get("parameter", "")

        baseline_result = self._send_baseline(target_url, method, parameter)
        if baseline_result.error:
            return baseline_result

        exploit_result = self._send_exploit(target_url, method, parameter, payload)
        if exploit_result.error:
            return exploit_result

        rr = self._analyze(baseline_result, exploit_result)
        if rr.timing_anomaly:
            self._stats["timing_anomalies"] += 1
        if rr.response_differs:
            self._stats["response_diffs"] += 1
        if rr.consistent:
            self._stats["consistent"] += 1
        return rr

    def get_stats(self) -> dict[str, int | float]:
        return dict(self._stats)

    def _send_baseline(self, url: str, method: str, param: str) -> ReplayResult:
        times: list[float] = []
        responses: list[str] = []
        statuses: list[int] = []
        for i in range(_REPLAY_SAMPLES):
            clean_url = self._remove_param(url, param)
            start = time.monotonic()
            try:
                resp = self._session.request(
                    method, clean_url, timeout=self._timeout, verify=True,
                )
                elapsed = time.monotonic() - start
                times.append(elapsed)
                responses.append(resp.text)
                statuses.append(resp.status_code)
            except requests.RequestException as e:
                return ReplayResult(error=f"baseline request {i}: {e}")
        return ReplayResult(
            baseline_times=times, baseline_responses=responses, baseline_statuses=statuses,
        )

    def _send_exploit(self, url: str, method: str, param: str, payload: str) -> ReplayResult:
        times: list[float] = []
        responses: list[str] = []
        statuses: list[int] = []
        exploit_url = self._inject_payload(url, param, payload)
        for i in range(_REPLAY_SAMPLES):
            start = time.monotonic()
            try:
                resp = self._session.request(
                    method, exploit_url, timeout=self._timeout, verify=True,
                )
                elapsed = time.monotonic() - start
                times.append(elapsed)
                responses.append(resp.text)
                statuses.append(resp.status_code)
            except requests.RequestException as e:
                return ReplayResult(error=f"exploit request {i}: {e}")
        return ReplayResult(
            exploit_times=times, exploit_responses=responses, exploit_statuses=statuses,
        )

    def _analyze(self, bl: ReplayResult, ex: ReplayResult) -> ReplayResult:
        if not bl.baseline_times or not ex.exploit_times:
            return ReplayResult(error="missing timing data")

        median_base, mad_base = compute_median_mad(bl.baseline_times)
        median_exp, _ = compute_median_mad(ex.exploit_times)

        threshold = 3.0 * (mad_base if mad_base > 0 else (median_base * 0.1 + 1.0))
        timing_anomaly = (median_exp - median_base) > threshold

        consistent = self._check_consistency(ex.exploit_responses, ex.exploit_statuses)

        norm_baselines = [normalize_response(r) for r in bl.baseline_responses]
        norm_exploits = [normalize_response(r) for r in ex.exploit_responses]
        bl_same = all(r == norm_baselines[0] for r in norm_baselines) if norm_baselines else True
        ex_same = all(r == norm_exploits[0] for r in norm_exploits) if norm_exploits else True
        if bl_same and ex_same and norm_baselines and norm_exploits:
            response_differs = norm_baselines[0] != norm_exploits[0]
        elif norm_baselines and norm_exploits:
            response_differs = True
        else:
            response_differs = False

        return ReplayResult(
            baseline_times=bl.baseline_times,
            exploit_times=ex.exploit_times,
            baseline_responses=bl.baseline_responses,
            exploit_responses=ex.exploit_responses,
            baseline_statuses=bl.baseline_statuses,
            exploit_statuses=ex.exploit_statuses,
            consistent=consistent,
            timing_anomaly=timing_anomaly,
            response_differs=response_differs,
            median_baseline_time=median_base,
            median_exploit_time=median_exp,
            mad_baseline_time=mad_base,
        )

    def _check_consistency(self, responses: list[str], statuses: list[int]) -> bool:
        if len(responses) < 2:
            return True
        normed = [normalize_response(r) for r in responses]
        first = normed[0]
        for r in normed[1:]:
            if r != first:
                return False
        first_status = statuses[0]
        for s in statuses[1:]:
            if s != first_status:
                return False
        return True

    def _remove_param(self, url: str, param: str) -> str:
        import urllib.parse
        parsed = urllib.parse.urlparse(url)
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        qs.pop(param, None)
        new_query = urllib.parse.urlencode(qs, doseq=True)
        return urllib.parse.urlunparse(parsed._replace(query=new_query))

    def _inject_payload(self, url: str, param: str, payload: str) -> str:
        import urllib.parse
        parsed = urllib.parse.urlparse(url)
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        qs[param] = [payload]
        new_query = urllib.parse.urlencode(qs, doseq=True)
        return urllib.parse.urlunparse(parsed._replace(query=new_query))
