
from framework.ai.memory import MemoryManager, ConversationMemory

def test_memory_window():
    mem = ConversationMemory("s1", max_turns=2)
    mem.add_turn("user", "1")
    mem.add_turn("assistant", "2")
    mem.add_turn("user", "3")
    
    history = mem.get_history()
    assert len(history) == 2
    assert history[0].content == "2"
    assert history[1].content == "3"

def test_memory_manager():
    mgr = MemoryManager()
    m1 = mgr.get_memory("s1")
    m2 = mgr.get_memory("s2")
    assert m1 != m2
    m1.add_turn("user", "hi")
    assert len(mgr.get_memory("s1").history) == 1
