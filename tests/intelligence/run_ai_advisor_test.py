import asyncio
import logging
import pytest
from unittest.mock import AsyncMock, MagicMock


from framework.intelligence.ai_advisor import AIAdvisor, AdvisorResponse
from framework.intelligence.models import RankedHypothesis, TechnologyAssessment, Evidence
from framework.ai.manager import AIManager

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("test_ai_advisor")

@pytest.mark.asyncio
async def test_ai_advisor_evaluate_success():

    print("Testing AIAdvisor evaluate success...")
    mock_ai = MagicMock(spec=AIManager)
    advisor = AIAdvisor(ai_manager=mock_ai)
    
    hyp = RankedHypothesis(
        hypothesis_id="hyp_1", title="SQLi", description="...", 
        confidence=0.5, priority=5.0, impact=0.8, exploitability=0.7, 
        business_risk="HIGH", evidence_count=1, technology_count=1, 
        ai_confidence=0.0, final_score=0.5, explanation="...", target_url="example.com"
    )
    techs = [TechnologyAssessment(detected_technology="mysql", confidence=0.9)]
    evidence = [Evidence(source="req", content="UNION SELECT")]
    
    mock_resp = MagicMock()
    mock_resp.content = '{"reasoning": "Strong SQLi pattern", "confidence": 0.9, "recommended_action": "Try sleep()", "evidence_used": ["UNION SELECT"]}'
    mock_ai.generate = AsyncMock(return_value=mock_resp)
    
    res = await advisor.evaluate_hypothesis(hyp, techs, evidence)
    assert isinstance(res, AdvisorResponse)
    assert res.confidence == 0.9
    assert "Strong SQLi pattern" in res.reasoning
    print("✅ AIAdvisor evaluate success passed")

@pytest.mark.asyncio
async def test_ai_advisor_no_manager():

    print("Testing AIAdvisor no manager...")
    advisor = AIAdvisor(ai_manager=None)
    hyp = RankedHypothesis(
        hypothesis_id="hyp_1", title="SQLi", description="...", 
        confidence=0.5, priority=5.0, impact=0.8, exploitability=0.7, 
        business_risk="HIGH", evidence_count=1, technology_count=1, 
        ai_confidence=0.0, final_score=0.5, explanation="...", target_url="example.com"
    )
    res = await advisor.evaluate_hypothesis(hyp, [], [])
    assert res.confidence == 0.0
    assert "AI Manager not configured" in res.reasoning
    print("✅ AIAdvisor no manager passed")

@pytest.mark.asyncio
async def test_ai_advisor_parsing_failure():

    print("Testing AIAdvisor parsing failure...")
    mock_ai = MagicMock(spec=AIManager)
    advisor = AIAdvisor(ai_manager=mock_ai)
    
    hyp = RankedHypothesis(
        hypothesis_id="hyp_1", title="SQLi", description="...", 
        confidence=0.5, priority=5.0, impact=0.8, exploitability=0.7, 
        business_risk="HIGH", evidence_count=1, technology_count=1, 
        ai_confidence=0.0, final_score=0.5, explanation="...", target_url="example.com"
    )
    
    mock_resp = MagicMock()
    mock_resp.content = "Not a JSON response"
    mock_ai.generate = AsyncMock(return_value=mock_resp)
    
    res = await advisor.evaluate_hypothesis(hyp, [], [])
    assert res.confidence == 0.0
    assert "Parsing error" in res.reasoning
    print("✅ AIAdvisor parsing failure passed")

@pytest.mark.asyncio
async def test_ai_advisor_timeout_handling():

    print("Testing AIAdvisor timeout handling...")
    mock_ai = MagicMock(spec=AIManager)
    advisor = AIAdvisor(ai_manager=mock_ai)
    
    hyp = RankedHypothesis(
        hypothesis_id="hyp_1", title="SQLi", description="...", 
        confidence=0.5, priority=5.0, impact=0.8, exploitability=0.7, 
        business_risk="HIGH", evidence_count=1, technology_count=1, 
        ai_confidence=0.0, final_score=0.5, explanation="...", target_url="example.com"
    )
    
    mock_ai.generate = AsyncMock(side_effect=Exception("Timeout"))
    
    res = await advisor.evaluate_hypothesis(hyp, [], [])
    assert res.confidence == 0.0
    assert "Timeout" in res.reasoning
    print("✅ AIAdvisor timeout handling passed")

async def main():
    try:
        await test_ai_advisor_evaluate_success()
        await test_ai_advisor_no_manager()
        await test_ai_advisor_parsing_failure()
        await test_ai_advisor_timeout_handling()
        print("\nALL AI ADVISOR TESTS PASSED! 🚀")
    except Exception as e:
        print(f"\n❌ Test failed: {e}")
        import traceback
        traceback.print_exc()
        exit(1)

if __name__ == "__main__":
    asyncio.run(main())
