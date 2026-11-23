import asyncio
import logging
import pytest
from unittest.mock import AsyncMock, MagicMock


from framework.intelligence.scope_parser import ScopeParser
from framework.intelligence.terms_parser import TermsParser
from framework.intelligence.technology_reasoner import TechnologyReasoner
from framework.intelligence.hypothesis_ranker import HypothesisRanker
from framework.intelligence.models import Evidence
from framework.hypothesis import Hypothesis
from framework.ai.manager import AIManager

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("intelligence_chain")

@pytest.mark.asyncio
async def test_intelligence_chain():

    print("🚀 Starting Intelligence Chain Integration Test...")
    
    # 1. Setup Mocks for AI Manager
    mock_ai = MagicMock(spec=AIManager)
    
    # Mock responses for ScopeParser and TermsParser
    async def mock_generate(session_id, prompt_text):
        class Response:
            def __init__(self, content):
                self.content = content
        
        if "scope" in session_id:
            return Response('{"in_scope_assets": ["example.com", "api.example.com"], "out_of_scope_assets": [], "constraints": []}')
        elif "terms" in session_id:
            return Response('{"allowed_testing": ["XSS", "SQLi"], "forbidden_testing": ["DoS"], "disclosure_policy": "private"}')
        return Response('{}')

    mock_ai.generate = AsyncMock(side_effect=mock_generate)
    
    # 2. Mock Inputs
    raw_scope = "In-scope: example.com, api.example.com. Out-of-scope: dev.example.com"
    raw_terms = "Allowed: XSS, SQLi. Forbidden: DoS."
    target_domain = "example.com"
    
    # 3. Scope Parser
    print("Step 1: Scope Parsing...")
    scope_parser = ScopeParser(ai_manager=mock_ai)
    scope_def = await scope_parser.parse(raw_scope)
    assert target_domain in scope_def.in_scope_assets
    print("✅ Scope parsed successfully")
    
    # 4. Terms Parser
    print("Step 2: Terms Parsing...")
    terms_parser = TermsParser(ai_manager=mock_ai)
    terms = await terms_parser.parse(raw_terms)
    assert "XSS" in terms.allowed_testing
    print("✅ Terms parsed successfully")
    
    # 5. Technology Reasoner
    print("Step 3: Technology Reasoning...")
    tech_reasoner = TechnologyReasoner(ai_manager=mock_ai)
    # TechnologyReasoner.assess takes fingerprints (List[Dict])
    mock_fingerprints = [
        {"name": "apache", "version": "2.4.49", "evidence": ["Server: Apache/2.4.49"]}
    ]
    tech_assessments = await tech_reasoner.assess(mock_fingerprints)
    assert len(tech_assessments) > 0
    print(f"✅ Technologies reasoned: {[t.detected_technology for t in tech_assessments]}")
    
    # 6. Hypothesis Ranking
    print("Step 4: Hypothesis Ranking...")
    ranker = HypothesisRanker()
    
    # Create dummy hypotheses
    hypotheses = [
        Hypothesis(
            target=target_domain,
            vulnerability_type="Path Traversal",
            pattern_name="Automated Path Traversal",
            confidence=0.7,
            evidence=["/etc/passwd", "bin/sh"],
        ),
        Hypothesis(
            target=target_domain,
            vulnerability_type="SQL Injection",
            pattern_name="Manual SQLi",
            confidence=0.6,
            evidence=["' OR 1=1--"],
        )
    ]
    
    # Match evidence for the ranker
    ranker_evidence = [
        Evidence(source="request", content="GET /etc/passwd", confidence=0.9),
        Evidence(source="request", content="GET /index.php?id=' OR 1=1--", confidence=0.8),
    ]
    
    ranked_hyps = await ranker.rank(
        hypotheses=hypotheses,
        tech_assessments=tech_assessments,
        evidence_list=ranker_evidence,
        business_metadata={"impact_score": 0.8}
    )
    
    assert len(ranked_hyps) > 0
    top_hyp = ranked_hyps[0]
    print(f"✅ Top Hypothesis: {top_hyp.title} | Score: {top_hyp.final_score}")
    print(f"Reasoning:\n{top_hyp.explanation}")
    
    # Final Verifications
    assert top_hyp.final_score >= 0
    assert top_hyp.final_score <= 1.0
    assert "Reasoning" in top_hyp.explanation
    
    print("\n🎉 Intelligence Chain Integration Test PASSED!")

if __name__ == "__main__":
    asyncio.run(test_intelligence_chain())
