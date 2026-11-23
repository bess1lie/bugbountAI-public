
import pytest
from framework.ai.prompts import PromptManager

def test_prompt_rendering():
    pm = PromptManager()
    pm.register("greet", "Hello {name}!", "Greeting")
    assert pm.render("greet", name="Alice") == "Hello Alice!"

def test_prompt_missing_var():
    pm = PromptManager()
    pm.register("greet", "Hello {name}!", "Greeting")
    with pytest.raises(KeyError):
        pm.render("greet")

def test_prompt_missing_template():
    pm = PromptManager()
    with pytest.raises(ValueError):
        pm.render("none")
