from __future__ import annotations

from framework.veto.gate import VetoGate, FindingStage


def _basic_finding(overrides: dict | None = None) -> dict:
    data = {
        "target_url": "https://example.com/page?id=1",
        "vulnerability_type": "SQLi",
        "evidence": "SQL syntax error near '1' at line 1",
        "raw_request": "GET /page?id=1' HTTP/1.1\nHost: example.com",
        "raw_response": "HTTP/1.1 200 OK\n\nError: SQL syntax error near '1'",
        "baseline_raw_request": "GET /page?id=1 HTTP/1.1\nHost: example.com",
        "baseline_raw_response": "HTTP/1.1 200 OK\n\nNormal page content",
        "timing": {"baseline_ms": [45, 48, 52], "exploit_ms": [120, 130, 125]},
        "headers": {"content-type": "text/html"},
        "cookies_used": ["session=abc"],
        "auth_profile": "hubspot_user",
    }
    if overrides:
        data.update(overrides)
    return data


class TestSQLiFalsePositive:
    def test_sqli_normal_error_message(self):
        gate = VetoGate()
        finding = _basic_finding({
            "evidence": "The server encountered an internal error and was unable to complete your request",
            "raw_response": "HTTP/1.1 500\n\nInternal Server Error: The server encountered an internal error",
            "baseline_raw_response": "HTTP/1.1 200 OK\n\nNormal page content",
        })
        stage = gate.evaluate(finding)
        assert stage != FindingStage.REPORTABLE

    def test_sqli_no_sql_keywords(self):
        gate = VetoGate()
        finding = _basic_finding({
            "evidence": "Parameter id seems injectable",
            "raw_response": "HTTP/1.1 200 OK\n\nJust some text without any SQL references",
            "match_markers": ["injectable"],
        })
        stage = gate.evaluate(finding)
        assert stage != FindingStage.REPORTABLE


class TestSSRFHtmlOnly:
    def test_ssrf_html_response_downgraded(self):
        gate = VetoGate()
        finding = _basic_finding({
            "vulnerability_type": "SSRF",
            "evidence": "SSRF: server fetched URL and returned HTML",
            "raw_response": "HTTP/1.1 200 OK\n<!DOCTYPE html>\n<html><body>Welcome</body></html>",
            "baseline_raw_response": "HTTP/1.1 200 OK\n<!DOCTYPE html>\n<html><body>Welcome</body></html>",
        })
        stage = gate.evaluate(finding)
        assert stage == FindingStage.SUSPECT

    def test_ssrf_metadata_ip_not_downgraded(self):
        gate = VetoGate()
        finding = _basic_finding({
            "vulnerability_type": "SSRF",
            "evidence": "SSRF: metadata endpoint accessible",
            "raw_response": "HTTP/1.1 200 OK\n{\"accountId\": \"12345\"}",
            "baseline_raw_response": "HTTP/1.1 404\nNot Found",
            "match_markers": ["169.254.169.254"],
        })
        stage = gate.evaluate(finding)
        assert stage != FindingStage.SUSPECT


class TestRandomTimingSpikes:
    def test_single_spike_not_anomaly(self):
        gate = VetoGate()
        finding = _basic_finding({
            "timing": {"baseline_ms": [45, 48, 5200], "exploit_ms": [50, 52, 48]},
        })
        score = gate._compute_evidence_score(finding)
        assert score.timing == 0.0

    def test_consistent_delay_detected(self):
        gate = VetoGate()
        finding = _basic_finding({
            "timing": {"baseline_ms": [45, 48, 52], "exploit_ms": [5100, 5200, 5300]},
        })
        score = gate._compute_evidence_score(finding)
        assert score.timing > 0


class TestJWTExpiration:
    def test_expired_jwt_response(self):
        gate = VetoGate()
        finding = _basic_finding({
            "raw_response": "HTTP/1.1 401\nWWW-Authenticate: Bearer error=invalid_token\n\ntoken expired",
            "baseline_raw_response": "HTTP/1.1 200 OK\n\nValid session",
            "evidence": "token expired",
        })
        stage = gate.evaluate(finding)
        assert stage != FindingStage.REPORTABLE

    def test_valid_jwt_ignored(self):
        gate = VetoGate()
        finding = _basic_finding({
            "evidence": "Access token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNry is valid",
        })
        stage = gate.evaluate(finding)
        assert stage != FindingStage.CONFIRMED


class TestReplayMismatch:
    def test_apply_replay_inconsistent(self):
        gate = VetoGate()
        finding = _basic_finding()
        gate.evaluate(finding)
        stage = gate.apply_replay(finding, replay_success=False)
        assert stage == FindingStage.SUSPECT

    def test_apply_replay_consistent(self):
        gate = VetoGate()
        finding = _basic_finding()
        gate.evaluate(finding)
        stage = gate.apply_replay(finding, replay_success=True)
        assert stage in (FindingStage.VERIFIED, FindingStage.CONFIRMED, FindingStage.REPORTABLE)


class TestDuplicateFindings:
    def test_duplicate_returns_discard(self):
        gate = VetoGate()
        a = _basic_finding({"target_url": "https://example.com/page?id=1"})
        b = _basic_finding({"target_url": "https://example.com/page?id=1"})
        first = gate.evaluate(a)
        assert first != FindingStage.DISCARD
        second = gate.evaluate(b)
        assert second == FindingStage.DISCARD

    def test_different_endpoints_not_deduped(self):
        gate = VetoGate()
        a = _basic_finding({"target_url": "https://example.com/a"})
        b = _basic_finding({"target_url": "https://example.com/b"})
        first = gate.evaluate(a)
        second = gate.evaluate(b)
        assert first != FindingStage.DISCARD
        assert second != FindingStage.DISCARD


class TestEdgeResponseCodes:
    def test_empty_response_suspect(self):
        gate = VetoGate()
        finding = _basic_finding({
            "raw_response": "",
            "baseline_raw_response": "",
        })
        stage = gate.evaluate(finding)
        assert stage == FindingStage.SUSPECT

    def test_404_response(self):
        gate = VetoGate()
        finding = {
            "target_url": "https://example.com/page",
            "vulnerability_type": "SQLi",
            "evidence": "error",
            "raw_request": "GET /page HTTP/1.1",
            "raw_response": "HTTP/1.1 404 Not Found\n\nNot Found",
            "baseline_raw_request": "GET /page HTTP/1.1",
            "baseline_raw_response": "HTTP/1.1 200 OK\n\nPage content",
            "timing": {"baseline_ms": [45, 48]},
            "headers": {"content-type": "text/html"},
            "cookies_used": ["session=abc"],
            "auth_profile": "hubspot_user",
        }
        stage = gate.evaluate(finding)
        assert stage != FindingStage.REPORTABLE

    def test_500_response(self):
        gate = VetoGate()
        finding = {
            "target_url": "https://example.com/page",
            "vulnerability_type": "SQLi",
            "evidence": "internal server error",
            "raw_request": "GET /page HTTP/1.1",
            "raw_response": "HTTP/1.1 500 Internal Server Error\n\nServer Error",
            "baseline_raw_request": "GET /page HTTP/1.1",
            "baseline_raw_response": "HTTP/1.1 200 OK\n\nPage content",
            "timing": {"baseline_ms": [45, 48]},
            "headers": {"content-type": "text/html"},
            "cookies_used": ["session=abc"],
            "auth_profile": "hubspot_user",
        }
        stage = gate.evaluate(finding)
        assert stage != FindingStage.REPORTABLE

    def test_redirect_chain(self):
        gate = VetoGate()
        finding = {
            "target_url": "https://example.com/page",
            "vulnerability_type": "SQLi",
            "evidence": "redirected",
            "raw_request": "GET /page HTTP/1.1",
            "raw_response": "HTTP/1.1 302 Found\nLocation: https://example.com/login\n\n",
            "baseline_raw_request": "GET /page HTTP/1.1",
            "baseline_raw_response": "HTTP/1.1 200 OK\n\nPage content",
            "timing": {"baseline_ms": [45, 48]},
            "headers": {"content-type": "text/html"},
            "cookies_used": ["session=abc"],
            "auth_profile": "hubspot_user",
        }
        stage = gate.evaluate(finding)
        assert stage != FindingStage.REPORTABLE

    def test_cloudflare_challenge(self):
        gate = VetoGate()
        finding = {
            "target_url": "https://example.com/page",
            "vulnerability_type": "SQLi",
            "evidence": "challenge page",
            "raw_request": "GET /page HTTP/1.1",
            "raw_response": "HTTP/1.1 403 Forbidden\nServer: cloudflare\n\n"
                           "<!DOCTYPE html>\n<html>\n<head><title>Challenge</title></head>\n"
                           "<body>Checking your browser</body></html>",
            "baseline_raw_request": "GET /page HTTP/1.1",
            "baseline_raw_response": "HTTP/1.1 403 Forbidden\nServer: cloudflare\n\n"
                                     "<!DOCTYPE html>\n<html>\n<head><title>Challenge</title></head>\n"
                                     "<body>Checking your browser</body></html>",
            "timing": {"baseline_ms": [45, 48]},
            "headers": {"content-type": "text/html"},
            "cookies_used": ["session=abc"],
            "auth_profile": "hubspot_user",
        }
        stage = gate.evaluate(finding)
        assert stage != FindingStage.REPORTABLE


class TestEvidenceIntegrity:
    def test_missing_timing_suspect(self):
        gate = VetoGate()
        finding = _basic_finding({"timing": None})
        stage = gate.evaluate(finding)
        assert stage == FindingStage.SUSPECT

    def test_missing_headers_suspect(self):
        gate = VetoGate()
        finding = _basic_finding({"headers": None})
        stage = gate.evaluate(finding)
        assert stage == FindingStage.SUSPECT

    def test_missing_auth_profile_suspect(self):
        gate = VetoGate()
        finding = _basic_finding({"auth_profile": ""})
        stage = gate.evaluate(finding)
        assert stage == FindingStage.SUSPECT

    def test_all_fields_present_verified(self):
        gate = VetoGate()
        finding = _basic_finding({"match_markers": ["SQL error"]})
        stage = gate.evaluate(finding)
        assert stage in (FindingStage.VERIFIED, FindingStage.CONFIRMED, FindingStage.REPORTABLE)


class TestCrossValidation:
    def test_two_methods_verified(self):
        gate = VetoGate()
        finding = _basic_finding({
            "evidence": [
                {"type": "error_based", "pattern": "SQL syntax"},
                {"type": "boolean_based", "pattern": "true/false diff"},
            ],
        })
        stage = gate.evaluate(finding)
        assert stage in (FindingStage.VERIFIED, FindingStage.CONFIRMED, FindingStage.REPORTABLE)
        assert finding.get("cross_validated") is True

    def test_one_method_max_verified(self):
        gate = VetoGate()
        finding = _basic_finding({
            "evidence": [
                {"type": "error_based", "pattern": "SQL syntax"},
            ],
        })
        stage = gate.evaluate(finding)
        assert stage != FindingStage.CONFIRMED


class TestQualityReport:
    def test_report_contains_required_fields(self):
        gate = VetoGate()
        gate.evaluate(_basic_finding({"target_url": "https://a.com"}))
        gate.evaluate(_basic_finding({"target_url": "https://b.com"}))
        report = gate.generate_quality_report()
        for key in ("total_findings", "discarded", "suspect", "verified",
                     "confirmed", "reportable", "duplicates",
                     "average_evidence_score", "average_confidence"):
            assert key in report

    def test_replay_stats_in_report(self):
        gate = VetoGate()
        gate.apply_replay({"target_url": "https://a.com", "finding_stage": "suspect"},
                          replay_success=True)
        gate.apply_replay({"target_url": "https://b.com", "finding_stage": "suspect"},
                          replay_success=False)
        report = gate.generate_quality_report()
        assert "average_replay_success" in report
