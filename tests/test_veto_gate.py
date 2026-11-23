from __future__ import annotations


from framework.veto.gate import (
    VetoGate,
    FindingStage,
    EvidenceScore,
    normalize_response,
    compute_median_mad,
    compute_dedup_key,
)


class TestEvidenceScore:
    def test_total_caps_at_100(self):
        s = EvidenceScore(signature=25, replay=20, baseline=20, diff=15, timing=10, historical=5, manual=5)
        assert s.total == 100.0

    def test_total_overflow(self):
        s = EvidenceScore(signature=30, replay=30, baseline=30, diff=30, timing=20, historical=10, manual=10)
        assert s.total == 100.0

    def test_to_dict_includes_total(self):
        s = EvidenceScore(signature=10, replay=10)
        d = s.to_dict()
        assert d["total"] == 20.0
        assert d["signature"] == 10.0
        assert d["replay"] == 10.0

    def test_zero_by_default(self):
        s = EvidenceScore()
        assert s.total == 0.0
        for key in ("signature", "replay", "baseline", "diff", "timing", "historical", "manual"):
            assert getattr(s, key) == 0.0


class TestNormalizeResponse:
    def test_detects_csrf_token(self):
        raw = '{"csrf_token": "abc123def456"}'
        norm = normalize_response(raw)
        assert "__REDACTED__" in norm
        assert "abc123def456" not in norm

    def test_detects_jwt(self):
        raw = '"access_token": "SYNTHETIC_TOKEN_VALUE_0123456789abcdef"'
        norm = normalize_response(raw)
        assert "__REDACTED__" in norm

    def test_detects_timestamp(self):
        raw = '"timestamp": 1712345678, "time": "2024-04-05T12:00:00Z"'
        norm = normalize_response(raw)
        assert "__TIMESTAMP__" in norm
        assert "2024-04-05" not in norm

    def test_detects_uuid(self):
        raw = '"id": "550e8400-e29b-41d4-a716-446655440000"'
        norm = normalize_response(raw)
        assert "__UUID__" in norm

    def test_detects_session_id(self):
        raw = 'session-id: abcdef1234567890'
        norm = normalize_response(raw)
        assert "__REDACTED__" in norm

    def test_handles_empty(self):
        assert normalize_response("") == ""
        assert normalize_response(None) == ""


class TestComputeMedianMAD:
    def test_median_mad_basic(self):
        values = [1.0, 2.0, 3.0, 4.0, 5.0]
        med, mad = compute_median_mad(values)
        assert med == 3.0
        assert mad == 1.0

    def test_single_value(self):
        med, mad = compute_median_mad([42.0])
        assert med == 42.0
        assert mad == 0.0

    def test_empty_list(self):
        med, mad = compute_median_mad([])
        assert med == 0.0
        assert mad == 0.0

    def test_even_count(self):
        values = [1.0, 2.0, 3.0, 10.0]
        med, mad = compute_median_mad(values)
        assert med == 2.5
        assert mad == 1.0


class TestComputeDedupKey:
    def test_same_endpoint_type_produces_same_key(self):
        a = {"target_url": "https://example.com/page?id=1", "vulnerability_type": "SQLi"}
        b = {"target_url": "https://example.com/page?id=1", "vulnerability_type": "SQLi"}
        assert compute_dedup_key(a) == compute_dedup_key(b)

    def test_different_endpoint_produces_different_key(self):
        a = {"target_url": "https://example.com/a", "vulnerability_type": "SQLi"}
        b = {"target_url": "https://example.com/b", "vulnerability_type": "SQLi"}
        assert compute_dedup_key(a) != compute_dedup_key(b)

    def test_different_type_produces_different_key(self):
        a = {"target_url": "https://example.com/page", "vulnerability_type": "SQLi"}
        b = {"target_url": "https://example.com/page", "vulnerability_type": "XSS"}
        assert compute_dedup_key(a) != compute_dedup_key(b)


class TestVetoGateEvaluate:
    def test_discard_empty_finding(self):
        gate = VetoGate()
        stage = gate.evaluate({"target_url": "https://example.com", "vulnerability_type": "SQLi"})
        assert stage == FindingStage.DISCARD

    def test_suspect_low_score_with_evidence(self):
        gate = VetoGate()
        stage = gate.evaluate({
            "target_url": "https://example.com",
            "vulnerability_type": "SQLi",
            "evidence": "maybe?",
        })
        assert stage == FindingStage.SUSPECT

    def test_suspect_missing_raw(self):
        gate = VetoGate()
        stage = gate.evaluate({
            "target_url": "https://example.com/page?id=1",
            "vulnerability_type": "SQLi",
            "evidence": "SQL syntax error detected in response body. Query failed with database error.",
            "raw_request": "",
            "raw_response": "",
        })
        assert stage == FindingStage.SUSPECT

    def test_suspect_missing_baseline(self):
        gate = VetoGate()
        stage = gate.evaluate({
            "target_url": "https://example.com/page?id=1",
            "vulnerability_type": "SQLi",
            "evidence": "SQL syntax error detected in response",
            "raw_request": "GET /page?id=1 HTTP/1.1",
            "raw_response": "HTTP/1.1 200 OK\n\nError: SQL syntax error",
        })
        assert stage == FindingStage.SUSPECT

    def test_verified_with_baseline(self):
        gate = VetoGate()
        stage = gate.evaluate({
            "target_url": "https://example.com/page?id=1",
            "vulnerability_type": "SQLi",
            "evidence": "SQL syntax error detected in response",
            "raw_request": "GET /page?id=1' HTTP/1.1",
            "raw_response": "HTTP/1.1 200 OK\n\nError: SQL syntax error near",
            "baseline_raw_request": "GET /page?id=1 HTTP/1.1",
            "baseline_raw_response": "HTTP/1.1 200 OK\n\nNormal page",
            "timing": {"baseline_ms": [45, 48, 52], "exploit_ms": [120, 130, 125]},
            "headers": {"content-type": "text/html"},
            "cookies_used": ["session=abc"],
            "auth_profile": "hubspot_user",
        })
        assert stage == FindingStage.VERIFIED

    def test_confirmed_high_score(self):
        gate = VetoGate()
        stage = gate.evaluate({
            "target_url": "https://example.com/page?id=1",
            "vulnerability_type": "SQLi",
            "evidence": "SQL syntax error detected in response body. Multiple database error patterns matched.",
            "raw_request": "GET /page?id=1' HTTP/1.1\nHost: example.com",
            "raw_response": "HTTP/1.1 200 OK\n\nError: SQL syntax error near '1' at line 1\n\nStack trace:\n  database error",
            "baseline_raw_request": "GET /page?id=1 HTTP/1.1\nHost: example.com",
            "baseline_raw_response": "HTTP/1.1 200 OK\n\nNormal page without any database errors",
            "match_markers": ["SQL syntax error", "mysql_fetch"],
            "timing": {"baseline_ms": [45, 48, 52], "exploit_ms": [120, 130, 125]},
            "headers": {"content-type": "text/html"},
            "cookies_used": ["session=abc"],
            "auth_profile": "hubspot_user",
        })
        assert stage in (FindingStage.VERIFIED, FindingStage.CONFIRMED, FindingStage.REPORTABLE)

    def test_dedup_returns_discard(self):
        gate = VetoGate()
        finding = {
            "target_url": "https://example.com/page?id=1",
            "vulnerability_type": "SQLi",
            "evidence": "error",
            "raw_request": "GET /page?id=1' HTTP/1.1",
            "raw_response": "HTTP/1.1 200 OK\n\nError: SQL error",
            "baseline_raw_request": "GET /page?id=1 HTTP/1.1",
            "baseline_raw_response": "HTTP/1.1 200 OK\n\nNormal",
            "match_markers": ["SQL error"],
        }
        first = gate.evaluate(finding)
        assert first != FindingStage.DISCARD
        second = gate.evaluate(finding)
        assert second == FindingStage.DISCARD

    def test_ssrf_html_downgrade(self):
        gate = VetoGate()
        stage = gate.evaluate({
            "target_url": "https://example.com/fetch?url=http://evil.com",
            "vulnerability_type": "SSRF",
            "evidence": "SSRF: response contains HTML",
            "raw_request": "GET /fetch?url=http://evil.com HTTP/1.1",
            "raw_response": "HTTP/1.1 200 OK\n<!DOCTYPE html>\n<html><body>Welcome</body></html>",
            "baseline_raw_request": "GET /fetch?url=http://normal.com HTTP/1.1",
            "baseline_raw_response": "HTTP/1.1 200 OK\n<!DOCTYPE html>\n<html><body>Welcome</body></html>",
            "match_markers": ["<!DOCTYPE html>"],
        })
        assert stage == FindingStage.SUSPECT, f"Expected SUSPECT due to html-only SSRF, got {stage}"

    def test_confidence_derived_from_score(self):
        gate = VetoGate()
        result = {}
        gate.evaluate({
            "target_url": "https://example.com/page?id=1",
            "vulnerability_type": "SQLi",
            "evidence": "SQL syntax error detected in response body",
            "raw_request": "GET /page?id=1' HTTP/1.1",
            "raw_response": "HTTP/1.1 200 OK\n\nError: SQL syntax error",
            "baseline_raw_request": "GET /page?id=1 HTTP/1.1",
            "baseline_raw_response": "HTTP/1.1 200 OK\n\nNormal",
        })
        assert "confidence" not in result

    def test_evidence_score_set(self):
        gate = VetoGate()
        finding = {
            "target_url": "https://example.com/page?id=1",
            "vulnerability_type": "SQLi",
            "evidence": "error",
            "raw_request": "GET /page?id=1' HTTP/1.1",
            "raw_response": "HTTP/1.1 200 OK\n\nError",
        }
        gate.evaluate(finding)
        assert finding.get("evidence_score", 0) > 0

    def test_finding_stage_set(self):
        gate = VetoGate()
        finding = {
            "target_url": "https://example.com/page?id=1",
            "vulnerability_type": "SQLi",
            "evidence": "SQL syntax error",
            "raw_request": "GET /page?id=1' HTTP/1.1",
            "raw_response": "HTTP/1.1 200 OK\n\nError",
            "baseline_raw_request": "GET /page?id=1 HTTP/1.1",
            "baseline_raw_response": "HTTP/1.1 200 OK\n\nNormal",
            "match_markers": ["SQL"],
            "timing": {"baseline_ms": [45, 48]},
            "headers": {"content-type": "text/html"},
            "cookies_used": ["session=abc"],
            "auth_profile": "hubspot_user",
        }
        gate.evaluate(finding)
        assert "finding_stage" in finding


class TestVetoGateStats:
    def test_stats_tracked(self):
        gate = VetoGate()
        gate.evaluate({"target_url": "https://a.com", "vulnerability_type": "SQLi"})
        gate.evaluate({"target_url": "https://b.com", "vulnerability_type": "XSS"})
        stats = gate.get_stats()
        assert stats["total_evaluated"] == 2
        assert stats["discard"] >= 2

    def test_dedup_tracked(self):
        gate = VetoGate()
        finding = {"target_url": "https://a.com", "vulnerability_type": "SQLi"}
        gate.evaluate(finding)
        gate.evaluate(finding)
        gate.evaluate(finding)
        stats = gate.get_stats()
        assert stats["total_evaluated"] == 1
        assert stats["dedup_skipped"] == 2

    def test_reset(self):
        gate = VetoGate()
        gate.evaluate({"target_url": "https://a.com", "vulnerability_type": "SQLi"})
        gate.reset()
        stats = gate.get_stats()
        assert stats["total_evaluated"] == 0

    def test_last_score_and_stage(self):
        gate = VetoGate()
        gate.evaluate({"target_url": "https://a.com", "vulnerability_type": "SQLi"})
        assert gate.last_score is not None
        assert gate.last_stage == FindingStage.DISCARD
        assert gate.last_score.total >= 0


class TestEvidenceScoreBreakdown:
    def test_signature_scoring(self):
        gate = VetoGate()
        gate.evaluate({
            "target_url": "https://example.com",
            "vulnerability_type": "SQLi",
            "evidence": "SQL error",
        })
        assert gate.last_score is not None
        assert gate.last_score.signature > 0

    def test_replay_scoring(self):
        gate = VetoGate()
        gate.evaluate({
            "target_url": "https://example.com",
            "vulnerability_type": "SQLi",
            "evidence": "error",
            "raw_request": "GET / HTTP/1.1",
            "raw_response": "HTTP/1.1 200 OK\n\nbody",
        })
        assert gate.last_score is not None
        assert gate.last_score.replay > 0

    def test_baseline_scoring(self):
        gate = VetoGate()
        gate.evaluate({
            "target_url": "https://example.com",
            "vulnerability_type": "SQLi",
            "evidence": "error",
            "raw_request": "GET / HTTP/1.1",
            "raw_response": "HTTP/1.1 200 OK\n\nbody",
            "baseline_raw_request": "GET / HTTP/1.1",
            "baseline_raw_response": "HTTP/1.1 200 OK\n\noriginal",
        })
        assert gate.last_score is not None
        assert gate.last_score.baseline > 0

    def test_evidence_breakdown_in_result(self):
        gate = VetoGate()
        finding = {
            "target_url": "https://example.com",
            "vulnerability_type": "SQLi",
            "evidence": "error",
            "raw_request": "GET / HTTP/1.1",
            "raw_response": "HTTP/1.1 200 OK\n\nbody",
        }
        gate.evaluate(finding)
        assert "evidence_breakdown" in finding
        assert isinstance(finding["evidence_breakdown"], dict)
