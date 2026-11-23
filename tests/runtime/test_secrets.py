import pytest
from pathlib import Path
from framework.runtime.secrets import SecretsManager, SecretMissingError

def test_secrets_loading(tmp_path: Path):
    env_path = tmp_path / "test.env"
    env_path.write_text("API_KEY=secret_123\nDATABASE_URL=postgres://localhost\n# Comment\n EMPTY_VAL=")

    sm = SecretsManager(env_file=str(env_path))
    assert sm.get("API_KEY") == "secret_123"
    assert sm.get("DATABASE_URL") == "postgres://localhost"
    assert sm.get("EMPTY_VAL") == ""
    assert sm.get("NON_EXISTENT") is None

def test_required_secret(tmp_path: Path):
    env_path = tmp_path / "test_req.env"
    env_path.write_text("REQUIRED=value")

    sm = SecretsManager(env_file=str(env_path))
    assert sm.get_required("REQUIRED") == "value"
    with pytest.raises(SecretMissingError):
        sm.get_required("MISSING")

def test_validation(tmp_path: Path):
    env_path = tmp_path / "test_val.env"
    env_path.write_text("KEY1=val1\nKEY2=val2")

    sm = SecretsManager(env_file=str(env_path))
    # Should pass
    sm.validate({"KEY1", "KEY2"})
    # Should fail
    with pytest.raises(SecretMissingError):
        sm.validate({"KEY1", "KEY3"})
