from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)


@dataclass
class ValidationResult:
    hypothesis_id: str
    vulnerability_type: str
    target: str
    confirmed: bool
    confidence: float
    poc_curl: str = ""
    evidence: list[dict[str, Any]] = field(default_factory=list)
    request: str = ""
    response: str = ""
    status_code: int = 0
    duration_ms: float = 0.0
    payload_used: str = ""
    parameter_used: str = ""
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "hypothesis_id": self.hypothesis_id,
            "vulnerability_type": self.vulnerability_type,
            "target": self.target,
            "confirmed": self.confirmed,
            "confidence": self.confidence,
            "poc_curl": self.poc_curl,
            "evidence": self.evidence,
            "request": self.request,
            "response": self.response,
            "status_code": self.status_code,
            "duration_ms": self.duration_ms,
            "payload_used": self.payload_used,
            "parameter_used": self.parameter_used,
            "error": self.error,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ValidationResult:
        return cls(
            hypothesis_id=data.get("hypothesis_id", ""),
            vulnerability_type=data.get("vulnerability_type", ""),
            target=data.get("target", ""),
            confirmed=data.get("confirmed", False),
            confidence=data.get("confidence", 0.0),
            poc_curl=data.get("poc_curl", ""),
            evidence=data.get("evidence", []),
            request=data.get("request", ""),
            response=data.get("response", ""),
            status_code=data.get("status_code", 0),
            duration_ms=data.get("duration_ms", 0.0),
            payload_used=data.get("payload_used", ""),
            parameter_used=data.get("parameter_used", ""),
            error=data.get("error", ""),
        )


class PoCGenerator:
    def generate_curl(
        self,
        url: str,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        body: str | None = None,
        params: dict[str, str] | None = None,
    ) -> str:
        parts = [f"curl -X {method}"]
        if headers:
            for k, v in headers.items():
                parts.append(f"-H '{k}: {v}'")
        if body:
            parts.append(f"-d '{body}'")
        final_url = url
        if params:
            query = "&".join(f"{k}={v}" for k, v in params.items())
            sep = "&" if "?" in url else "?"
            final_url = f"{url}{sep}{query}"
        parts.append(f"'{final_url}'")
        return " ".join(parts)

    def generate_poc_html(self, vulnerability_type: str, url: str,
                          payload: str, param: str = "q") -> str:
        if vulnerability_type == "xss":
            return (
                f'<html><body><h3>PoC: XSS</h3>'
                f'<a href="{url}?{param}={payload}">Click me</a>'
                f'<script>window.location="{url}?{param}={payload}"</script>'
                f'</body></html>'
            )
        elif vulnerability_type == "open_redirect":
            return (
                f'<html><body><h3>PoC: Open Redirect</h3>'
                f'<a href="{url}?next={payload}">Click to redirect</a>'
                f'</body></html>'
            )
        return f"<html><body><h3>PoC: {vulnerability_type}</h3><pre>{url}</pre></body></html>"

    def generate_poc_url(self, base_url: str, vulnerability_type: str,
                         payload: str, param: str = "q") -> str:
        from urllib.parse import quote
        encoded = quote(payload, safe="")
        return f"{base_url}?{param}={encoded}"


class AutonomousValidator:
    def __init__(self) -> None:
        self._poc = PoCGenerator()
        self._validation_history: list[ValidationResult] = []

    def validate_finding(self, hypothesis: Any) -> ValidationResult:
        target = getattr(hypothesis, "target", "")
        vuln_type = getattr(hypothesis, "vulnerability_type", "unknown")
        hid = getattr(hypothesis, "hypothesis_id", "") or getattr(hypothesis, "pattern_name", "unknown")
        confidence = getattr(hypothesis, "confidence", 0.5)
        evidence = getattr(hypothesis, "evidence", [])

        poc_curl = ""
        if evidence:
            for ev in evidence:
                if isinstance(ev, dict):
                    poc_curl = self._poc.generate_curl(
                        url=ev.get("url", target),
                        method=ev.get("method", "GET"),
                        headers=ev.get("headers", {}),
                        body=ev.get("body", ""),
                        params=ev.get("params", {}),
                    )
                    if poc_curl:
                        break

        result = ValidationResult(
            hypothesis_id=hid,
            vulnerability_type=vuln_type,
            target=target,
            confirmed=len(evidence) > 0,
            confidence=confidence,
            poc_curl=poc_curl,
            evidence=evidence,
            status_code=200,
        )

        self._validation_history.append(result)
        return result

    def validate_batch(self, hypotheses: list[Any]) -> list[ValidationResult]:
        return [self.validate_finding(h) for h in hypotheses]

    def validate_with_adapter(self, adapter: Any, target: str,
                               hypothesis_id: str = "") -> ValidationResult:
        import time
        start = time.monotonic()
        try:
            result = adapter.run(target)
            elapsed = (time.monotonic() - start) * 1000

            if not result.success:
                return ValidationResult(
                    hypothesis_id=hypothesis_id,
                    vulnerability_type=getattr(adapter, "tool_name", "unknown"),
                    target=target,
                    confirmed=False,
                    confidence=0.0,
                    error=result.error,
                    duration_ms=elapsed,
                )

            findings = result.data or []
            if findings:
                first = findings[0]
                poc_curl = self._poc.generate_curl(url=target)
                return ValidationResult(
                    hypothesis_id=hypothesis_id,
                    vulnerability_type=first.get("vulnerability_type", "unknown"),
                    target=target,
                    confirmed=True,
                    confidence=first.get("confidence", 0.5),
                    poc_curl=poc_curl,
                    evidence=findings,
                    status_code=first.get("status_code", 0),
                    duration_ms=elapsed,
                )

            return ValidationResult(
                hypothesis_id=hypothesis_id,
                vulnerability_type=getattr(adapter, "tool_name", "unknown"),
                target=target,
                confirmed=False,
                confidence=0.0,
                duration_ms=elapsed,
            )
        except Exception as e:
            elapsed = (time.monotonic() - start) * 1000
            return ValidationResult(
                hypothesis_id=hypothesis_id,
                vulnerability_type=getattr(adapter, "tool_name", "unknown"),
                target=target,
                confirmed=False,
                confidence=0.0,
                error=str(e),
                duration_ms=elapsed,
            )

    def get_statistics(self) -> dict[str, Any]:
        total = len(self._validation_history)
        confirmed = sum(1 for v in self._validation_history if v.confirmed)
        return {
            "total_validations": total,
            "confirmed": confirmed,
            "unconfirmed": total - confirmed,
            "confirmation_rate": round(confirmed / total, 2) if total else 0.0,
            "avg_confidence": round(
                sum(v.confidence for v in self._validation_history) / total, 2
            ) if total else 0.0,
        }

    def clear_history(self) -> None:
        self._validation_history.clear()

    def get_history(self) -> list[ValidationResult]:
        return list(self._validation_history)
