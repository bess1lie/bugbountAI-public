from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import List, Optional
from .models import RankedHypothesis

logger = logging.getLogger(__name__)

@dataclass
class DuplicateStatus:
    is_duplicate: bool
    duplicate_type: Optional[str] = None  # "exact" or "pattern"
    original_id: Optional[str] = None
    confidence: float = 0.0

class DuplicateDetector:
    """
    Two-level engine to detect duplicate vulnerability hypotheses.
    1. Exact: URL + Parameter + VulnType
    2. Pattern: ProgramID + TechStack + VulnClass
    """

    def __init__(self, program_id: str = "default"):
        self.program_id = program_id

    def _get_exact_signature(self, h: RankedHypothesis) -> str:
        # Exact signature: URL (normalized) + Params + Type
        url = h.target_url.rstrip("/") if h.target_url else ""
        params = sorted(h.target_params) if h.target_params else []
        return f"{url}|{','.join(params)}|{h.title.lower()}"


    def _get_pattern_signature(self, h: RankedHypothesis) -> str:
        # Pattern signature: Program + Tech + Type
        tech = sorted(h.detected_technologies) if h.detected_technologies else []
        # Use canonical type for patterns
        vuln_class = self._get_canonical_type(h.title)
        return f"{self.program_id}|{','.join(tech)}|{vuln_class}"

    def _get_canonical_type(self, vuln_type: str) -> str:
        TYPE_SYNONYMS = {
            "sqli": {"sql injection", "sql injection (blind)", "sql injection (blind time-based)", "sql injection (error-based)", "sql injection (boolean-based)"},
            "xss": {"cross-site scripting (reflected)", "out-of-band xss", "cross-site scripting"},
            "ssrf": {"ssrf (cloud metadata)", "ssrf (internal network)", "ssrf (dns rebinding)", "out-of-band ssrf"},
            "lfi": {"local file inclusion (path traversal)", "local file inclusion (double encoding)", "local file inclusion (wrapper)", "local file inclusion (configuration disclosure)", "local file inclusion (source disclosure)"},
            "cmd_inj": {"command injection (time-based)", "command injection (output-based)", "command injection (environment leak)"},
        }
        vt = vuln_type.lower()
        for key, synonyms in TYPE_SYNONYMS.items():
            if vt in synonyms or vt == key:
                return key
        return vt

    def check(self, current: RankedHypothesis, existing: List[RankedHypothesis]) -> DuplicateStatus:
        """
        Checks if the current hypothesis is a duplicate of any existing ones.
        Returns the best match.
        """
        best_match: Optional[DuplicateStatus] = None
        
        current_exact = self._get_exact_signature(current)
        
        for ex in existing:
            # 1. Exact Check
            if self._get_exact_signature(ex) == current_exact:
                return DuplicateStatus(is_duplicate=True, duplicate_type="exact", original_id=ex.hypothesis_id, confidence=1.0)
            
            # 2. Scoring based match (Partial)
            score = 0.0
            # Type match
            if self._get_canonical_type(ex.title) == self._get_canonical_type(current.title):
                score += 0.4
            
            # URL match (normalized)
            url_ex = ex.target_url.rstrip("/") if ex.target_url else ""
            url_cur = current.target_url.rstrip("/") if current.target_url else ""
            if url_ex == url_cur:
                score += 0.3
            
            # Params match
            params_ex = set(ex.target_params) if ex.target_params else set()
            params_cur = set(current.target_params) if current.target_params else set()
            if params_ex == params_cur and params_ex:
                score += 0.2
            
            # Tech match
            tech_ex = set(ex.detected_technologies) if ex.detected_technologies else set()
            tech_cur = set(current.detected_technologies) if current.detected_technologies else set()
            if tech_ex == tech_cur and tech_ex:
                score += 0.1
            
            if score >= 0.6:
                if best_match is None or score > best_match.confidence:
                    best_match = DuplicateStatus(is_duplicate=True, duplicate_type="partial", original_id=ex.hypothesis_id, confidence=score)

        
        return best_match if best_match else DuplicateStatus(is_duplicate=False)


    def detect(self, hypotheses: List[RankedHypothesis]) -> List[RankedHypothesis]:
        """
        Processes a list of hypotheses and marks duplicates.
        """
        processed: List[RankedHypothesis] = []
        for h in hypotheses:
            status = self.check(h, processed)
            if status.is_duplicate:
                h.duplicate_of = status.original_id
                h.duplicate_confidence = status.confidence
            processed.append(h)
        return processed
