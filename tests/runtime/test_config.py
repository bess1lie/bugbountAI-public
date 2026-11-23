import pytest
from pathlib import Path
from framework.runtime.config import ConfigurationManager, ConfigError, AIProvider

def test_default_config():
    cm = ConfigurationManager(config_file=None, env_file=None)
    config = cm.config
    assert config.concurrency.max_workers == 5
    assert config.ai_provider == AIProvider.GEMMA
    assert config.env == "development"

def test_config_file_override(tmp_path: Path):
    config_path = tmp_path / "test_config.json"
    import json
    config_path.write_text(json.dumps({
        "concurrency": {"max_workers": 10},
        "ai_provider": "openai",
        "env": "production"
    }))
    cm = ConfigurationManager(config_file=str(config_path), env_file=None)
    config = cm.config
    assert config.concurrency.max_workers == 10
    assert config.ai_provider == AIProvider.OPENAI
    assert config.env == "production"

def test_env_override(tmp_path: Path):
    env_path = tmp_path / "test_env.env"
    env_path.write_text("CONCURRENCY_MAX_WORKERS=20\nAI_PROVIDER=anthropic")
    cm = ConfigurationManager(config_file=None, env_file=str(env_path))
    config = cm.config
    assert config.concurrency.max_workers == 20
    assert config.ai_provider == AIProvider.ANTHROPIC

def test_invalid_config(tmp_path: Path):
    config_path = tmp_path / "test_invalid.json"
    import json
    config_path.write_text(json.dumps({"concurrency": {"max_workers": -1}}))
    with pytest.raises(ConfigError):
        ConfigurationManager(config_file=str(config_path), env_file=None)

def test_immutability():
    cm = ConfigurationManager(config_file=None, env_file=None)
    config = cm.config
    with pytest.raises(Exception):
        config.env = "hacked"
