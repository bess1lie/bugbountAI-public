
from framework.ai.compression import ContextCompressor
from framework.ai.models import ConversationTurn

def test_compression_logic():
    # max_tokens = 10 -> approx 40 chars
    compressor = ContextCompressor(max_tokens=10)
    history = [
        ConversationTurn(role="system", content="System Prompt"), # 13 chars
        ConversationTurn(role="user", content="Msg 1: " + "a"*50), # 57 chars
        ConversationTurn(role="user", content="Msg 2: " + "b"*50), # 57 chars
        ConversationTurn(role="user", content="Msg 3: Short"), # 13 chars
    ]
    
    compressed = compressor.compress(history)
    # Total allowed: 40. 
    # System Prompt (13) + Msg 3 (13) = 26 < 40.
    # If it adds Msg 2 (57), it exceeds 40.
    
    assert len(compressed) < len(history)
    assert compressed[0].role == "system"
    assert "Msg 3" in compressed[-1].content

def test_no_compression_needed():
    compressor = ContextCompressor(max_tokens=1000)
    history = [ConversationTurn(role="user", content="hi")]
    assert compressor.compress(history) == history
