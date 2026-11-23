from unittest.mock import MagicMock
import pytest

from framework.evidence import EvidenceEngine, EvidenceRecord, EvidenceChain, RequestResponse


@pytest.fixture
def engine():
    return EvidenceEngine()


@pytest.fixture
def sample_rr():
    return RequestResponse(
        request_method="GET",
        request_url="https://example.com/search?q=test",
        request_headers={"User-Agent": "Mozilla/5.0"},
        response_status=200,
        response_headers={"Content-Type": "text/html"},
        response_body="<html>test</html>",
        response_time_ms=150.0,
    )


@pytest.fixture
def sample_record(sample_rr):
    return EvidenceRecord(
        evidence_id="ev_001",
        vulnerability_type="xss",
        target="https://example.com/search",
        request_response=sample_rr,
        confidence=0.85,
        payload="<script>alert(1)</script>",
        parameter="q",
    )


class TestRequestResponse:
    def test_to_dict(self, sample_rr):
        d = sample_rr.to_dict()
        assert d["request_method"] == "GET"
        assert d["response_status"] == 200

    def test_from_dict(self):
        data = {"request_method": "POST", "request_url": "https://example.com/api", "response_status": 201}
        rr = RequestResponse.from_dict(data)
        assert rr.request_method == "POST"
        assert rr.response_status == 201

    def test_from_dict_defaults(self):
        rr = RequestResponse.from_dict({})
        assert rr.request_method == "GET"
        assert rr.response_status == 0

    def test_compute_signature(self, sample_rr):
        sig = sample_rr.compute_signature()
        assert len(sig) == 16
        assert isinstance(sig, str)


class TestEvidenceRecord:
    def test_to_dict(self, sample_record):
        d = sample_record.to_dict()
        assert d["evidence_id"] == "ev_001"
        assert d["vulnerability_type"] == "xss"

    def test_from_dict(self):
        data = {
            "evidence_id": "ev_002",
            "vulnerability_type": "sqli",
            "target": "https://example.com",
            "request_response": {"request_method": "POST", "response_status": 500},
            "confidence": 0.9,
            "payload": "' OR '1'='1",
            "parameter": "id",
        }
        record = EvidenceRecord.from_dict(data)
        assert record.evidence_id == "ev_002"
        assert record.vulnerability_type == "sqli"
        assert record.request_response.request_method == "POST"
        assert record.payload == "' OR '1'='1"

    def test_from_dict_defaults(self):
        record = EvidenceRecord.from_dict({})
        assert record.evidence_id == ""
        assert record.evidence_type == "http"

    def test_compute_fingerprint(self, sample_record):
        fp = sample_record.compute_fingerprint()
        assert len(fp) == 32
        assert isinstance(fp, str)

    def test_different_records_different_fingerprints(self):
        rr1 = RequestResponse(request_url="https://a.com", response_status=200, response_body="ok")
        rr2 = RequestResponse(request_url="https://b.com", response_status=200, response_body="ok")
        r1 = EvidenceRecord(evidence_id="1", vulnerability_type="xss", target="https://a.com", request_response=rr1)
        r2 = EvidenceRecord(evidence_id="2", vulnerability_type="xss", target="https://b.com", request_response=rr2)
        assert r1.compute_fingerprint() != r2.compute_fingerprint()

    def test_auto_captured_at(self):
        record = EvidenceRecord(evidence_id="test", vulnerability_type="xss", target="x", request_response=RequestResponse())
        assert record.captured_at != ""


class TestEvidenceChain:
    def test_create_chain(self):
        chain = EvidenceChain(chain_id="ch_001", hypothesis_id="hyp_001")
        assert chain.chain_id == "ch_001"
        assert chain.hypothesis_id == "hyp_001"
        assert len(chain.records) == 0

    def test_add_record(self, sample_record):
        chain = EvidenceChain(chain_id="ch_001", hypothesis_id="hyp_001")
        chain.add_record(sample_record)
        assert len(chain.records) == 1

    def test_to_dict(self, sample_record):
        chain = EvidenceChain(chain_id="ch_001", hypothesis_id="hyp_001")
        chain.add_record(sample_record)
        d = chain.to_dict()
        assert d["chain_id"] == "ch_001"
        assert len(d["records"]) == 1

    def test_from_dict(self):
        data = {
            "chain_id": "ch_002",
            "hypothesis_id": "hyp_002",
            "records": [
                {
                    "evidence_id": "ev_001",
                    "vulnerability_type": "xss",
                    "target": "https://example.com",
                    "request_response": {"response_status": 200},
                }
            ],
        }
        chain = EvidenceChain.from_dict(data)
        assert chain.chain_id == "ch_002"
        assert len(chain.records) == 1

    def test_auto_timestamps(self):
        chain = EvidenceChain(chain_id="test", hypothesis_id="test")
        assert chain.created_at != ""
        assert chain.updated_at != ""


class TestEvidenceEngine:
    def test_create_chain(self, engine):
        chain = engine.create_chain("ch_001", "hyp_001")
        assert chain.chain_id == "ch_001"

    def test_record_evidence(self, engine, sample_record):
        engine.create_chain("ch_001", "hyp_001")
        result = engine.record_evidence("ch_001", sample_record)
        assert result is not None
        assert result.evidence_id == "ev_001"

    def test_record_evidence_no_chain(self, engine, sample_record):
        result = engine.record_evidence("nonexistent", sample_record)
        assert result is None

    def test_get_chain(self, engine):
        engine.create_chain("ch_001", "hyp_001")
        chain = engine.get_chain("ch_001")
        assert chain is not None
        assert chain.chain_id == "ch_001"

    def test_get_chain_not_found(self, engine):
        assert engine.get_chain("nonexistent") is None

    def test_get_chain_by_hypothesis(self, engine):
        engine.create_chain("ch_001", "hyp_001")
        chain = engine.get_chain_by_hypothesis("hyp_001")
        assert chain is not None
        assert chain.hypothesis_id == "hyp_001"

    def test_get_chain_by_hypothesis_not_found(self, engine):
        assert engine.get_chain_by_hypothesis("nonexistent") is None

    def test_get_all_chains(self, engine):
        engine.create_chain("ch_001", "hyp_001")
        engine.create_chain("ch_002", "hyp_002")
        chains = engine.get_all_chains()
        assert len(chains) == 2

    def test_remove_chain(self, engine):
        engine.create_chain("ch_001", "hyp_001")
        assert engine.remove_chain("ch_001") is True
        assert engine.get_chain("ch_001") is None

    def test_remove_chain_not_found(self, engine):
        assert engine.remove_chain("nonexistent") is False

    def test_clear(self, engine):
        engine.create_chain("ch_001", "hyp_001")
        engine.clear()
        assert len(engine.get_all_chains()) == 0

    def test_statistics_empty(self, engine):
        stats = engine.get_statistics()
        assert stats["total_chains"] == 0
        assert stats["total_records"] == 0

    def test_statistics_after_records(self, engine, sample_record):
        engine.create_chain("ch_001", "hyp_001")
        engine.record_evidence("ch_001", sample_record)
        stats = engine.get_statistics()
        assert stats["total_chains"] == 1
        assert stats["total_records"] == 1

    def test_find_duplicates(self, engine, sample_record):
        engine.create_chain("ch_001", "hyp_001")
        engine.record_evidence("ch_001", sample_record)
        duplicates = engine.find_duplicates(sample_record)
        assert len(duplicates) == 1

    def test_find_duplicates_none(self, engine, sample_record):
        engine.create_chain("ch_001", "hyp_001")
        rr2 = RequestResponse(request_url="https://different.com", response_status=404)
        r2 = EvidenceRecord(evidence_id="ev_002", vulnerability_type="sqli", target="https://different.com", request_response=rr2)
        duplicates = engine.find_duplicates(r2)
        assert len(duplicates) == 0

    def test_capture_from_adapter_result(self, engine):
        result = MagicMock()
        result.data = [{"vulnerability_type": "xss", "payload": "<script>", "parameter": "q", "confidence": 0.9, "status_code": 200, "target_url": "https://example.com"}]
        result.target_url = "https://example.com"

        record = engine.capture_from_adapter_result("ch_001", "hyp_001", result)
        assert record is not None
        assert record.vulnerability_type == "xss"
        assert record.payload == "<script>"

        chain = engine.get_chain("ch_001")
        assert chain is not None
        assert len(chain.records) == 1

    def test_capture_from_adapter_result_empty(self, engine):
        result = MagicMock()
        result.data = []
        record = engine.capture_from_adapter_result("ch_001", "hyp_001", result)
        assert record is None

    def test_export_all(self, engine, sample_record):
        engine.create_chain("ch_001", "hyp_001")
        engine.record_evidence("ch_001", sample_record)
        exported = engine.export_all()
        assert "chains" in exported
        assert "statistics" in exported
        assert "ch_001" in exported["chains"]
