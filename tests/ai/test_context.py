
from framework.ai.context import ContextBuilder
from framework.ai.models import ConversationTurn

def test_context_builder():
    builder = ContextBuilder(system_prompt="You are a Bot")
    history = [ConversationTurn(role="user", content="hi")]
    req = builder.build_request("How are you?", history)
    
    assert req.prompt == "How are you?"
    assert len(req.history) == 2
    assert req.history[0].role == "system"
    assert req.history[0].content == "You are a Bot"
    assert req.history[1].content == "hi"
