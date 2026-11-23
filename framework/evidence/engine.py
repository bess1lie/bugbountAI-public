from __future__ import annotations

import hashlib
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

logger = logging.getLogger(__name__)


@dataclass
class RequestResponse:
    request_method: str = "GET"
    request_url: str = ""
    request_headers: dict[str, str] = field(default_factory=dict)
    request_body: str = ""
    response_status: int = 0
    response_headers: dict[str, str] = field(default_factory=dict)
    response_body: str = ""
    response_time_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "request_method": self.request_method,
            "request_url": self.request_url,
            "request_headers": self.request_headers,
            "request_body": self.request_body,
            "response_status": self.response_status,
            "response_headers": self.response_headers,
            "response_body": self.response_body,
            "response_time_ms": self.response_time_ms,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RequestResponse:
        return cls(
            request_method=data.get("request_method", "GET"),
            request_url=data.get("request_url", ""),
            request_headers=data.get("request_headers", {}),
            request_body=data.get("request_body", ""),
            response_status=data.get("response_status", 0),
            response_headers=data.get("response_headers", {}),
            response_body=data.get("response_body", ""),
            response_time_ms=data.get("response_time_ms", 0.0),
        )

    def compute_signature(self) -> str:
        raw = f"{self.request_method}:{self.request_url}:{self.response_status}:{len(self.response_body)}"
        return hashlib.sha256(raw.encode()).hexdigest()[:16]


@dataclass
class EvidenceRecord:
    evidence_id: str
    vulnerability_type: str
    target: str
    request_response: RequestResponse
    confidence: float = 0.0
    payload: str = ""
    parameter: str = ""
    evidence_type: str = "http"
    tags: list[str] = field(default_factory=list)
    captured_at: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.captured_at:
            self.captured_at = datetime.now(timezone.utc).isoformat()

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "vulnerability_type": self.vulnerability_type,
            "target": self.target,
            "request_response": self.request_response.to_dict(),
            "confidence": self.confidence,
            "payload": self.payload,
            "parameter": self.parameter,
            "evidence_type": self.evidence_type,
            "tags": self.tags,
            "captured_at": self.captured_at,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EvidenceRecord:
        rr = RequestResponse.from_dict(data.get("request_response", {}))
        return cls(
            evidence_id=data.get("evidence_id", ""),
            vulnerability_type=data.get("vulnerability_type", ""),
            target=data.get("target", ""),
            request_response=rr,
            confidence=data.get("confidence", 0.0),
            payload=data.get("payload", ""),
            parameter=data.get("parameter", ""),
            evidence_type=data.get("evidence_type", "http"),
            tags=data.get("tags", []),
            captured_at=data.get("captured_at", ""),
            metadata=data.get("metadata", {}),
        )

    def compute_fingerprint(self) -> str:
        sig = self.request_response.compute_signature()
        raw = f"{self.vulnerability_type}:{self.target}:{sig}:{self.payload}"
        return hashlib.sha256(raw.encode()).hexdigest()[:32]


@dataclass
class EvidenceChain:
    chain_id: str
    hypothesis_id: str
    records: list[EvidenceRecord] = field(default_factory=list)
    created_at: str = ""
    updated_at: str = ""

    def __post_init__(self) -> None:
        if not self.created_at:
            self.created_at = datetime.now(timezone.utc).isoformat()
        if not self.updated_at:
            self.updated_at = self.created_at

    def add_record(self, record: EvidenceRecord) -> None:
        self.records.append(record)
        self.updated_at = datetime.now(timezone.utc).isoformat()

    def to_dict(self) -> dict[str, Any]:
        return {
            "chain_id": self.chain_id,
            "hypothesis_id": self.hypothesis_id,
            "records": [r.to_dict() for r in self.records],
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EvidenceChain:
        records = [EvidenceRecord.from_dict(r) for r in data.get("records", [])]
        return cls(
            chain_id=data.get("chain_id", ""),
            hypothesis_id=data.get("hypothesis_id", ""),
            records=records,
            created_at=data.get("created_at", ""),
            updated_at=data.get("updated_at", ""),
        )


class EvidenceEngine:
    def __init__(self) -> None:
        self._chains: dict[str, EvidenceChain] = {}

    def create_chain(self, chain_id: str, hypothesis_id: str) -> EvidenceChain:
        chain = EvidenceChain(chain_id=chain_id, hypothesis_id=hypothesis_id)
        self._chains[chain_id] = chain
        return chain

    def record_evidence(self, chain_id: str, record: EvidenceRecord) -> EvidenceRecord | None:
        chain = self._chains.get(chain_id)
        if not chain:
            logger.warning("Evidence chain %s not found", chain_id)
            return None
        chain.add_record(record)
        return record

    def get_chain(self, chain_id: str) -> EvidenceChain | None:
        return self._chains.get(chain_id)

    def get_chain_by_hypothesis(self, hypothesis_id: str) -> EvidenceChain | None:
        for chain in self._chains.values():
            if chain.hypothesis_id == hypothesis_id:
                return chain
        return None

    def get_all_chains(self) -> list[EvidenceChain]:
        return list(self._chains.values())

    def remove_chain(self, chain_id: str) -> bool:
        if chain_id in self._chains:
            del self._chains[chain_id]
            return True
        return False

    def clear(self) -> None:
        self._chains.clear()

    def get_statistics(self) -> dict[str, Any]:
        total_chains = len(self._chains)
        total_records = sum(len(c.records) for c in self._chains.values())
        return {
            "total_chains": total_chains,
            "total_records": total_records,
            "avg_records_per_chain": round(total_records / total_chains, 1) if total_chains else 0.0,
        }

    def find_duplicates(self, record: EvidenceRecord) -> list[EvidenceRecord]:
        fingerprint = record.compute_fingerprint()
        duplicates: list[EvidenceRecord] = []
        for chain in self._chains.values():
            for existing in chain.records:
                if existing.compute_fingerprint() == fingerprint:
                    duplicates.append(existing)
        return duplicates

    def capture_from_adapter_result(self, chain_id: str, hypothesis_id: str,
                                     result: Any) -> EvidenceRecord | None:
        if not hasattr(result, "data") or not result.data:
            return None

        chain = self._chains.get(chain_id)
        if not chain:
            chain = self.create_chain(chain_id, hypothesis_id)

        first = result.data[0] if isinstance(result.data, list) else result.data
        if isinstance(first, dict):
            vuln_type = first.get("vulnerability_type", "unknown")
            payload = first.get("payload", "")
            parameter = first.get("parameter", "")
            confidence = first.get("confidence", 0.0)
        else:
            vuln_type = "unknown"
            payload = ""
            parameter = ""
            confidence = 0.0

        target = getattr(result, "target_url", "") or first.get("target_url", "")

        rr = RequestResponse(
            request_method="GET",
            request_url=target,
            response_status=first.get("status_code", 0),
            response_body=first.get("response", ""),
        )

        record = EvidenceRecord(
            evidence_id=f"ev_{chain_id}_{len(chain.records)}",
            vulnerability_type=vuln_type,
            target=target,
            request_response=rr,
            confidence=confidence,
            payload=payload,
            parameter=parameter,
        )

        chain.add_record(record)
        return record

    def export_all(self) -> dict[str, Any]:
        return {
            "chains": {cid: chain.to_dict() for cid, chain in self._chains.items()},
            "statistics": self.get_statistics(),
        }
