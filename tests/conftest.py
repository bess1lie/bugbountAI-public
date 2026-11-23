"""Shared test isolation fixtures.

The framework keeps all user data under :func:`framework.paths.get_data_home`.
Tests must never use the real home directory or write into tracked source
files, so every test gets a fresh temporary ``BUGBOUNTAI_HOME``.

The knowledge base is also a persisted singleton used by hypothesis
deduplication.  Without isolation, tests would read (and write) the real
campaign knowledge base, making results depend on previous runs.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from framework.knowledge.base import KnowledgeBase
from framework.paths import DATA_HOME_ENV


@pytest.fixture(autouse=True)
def isolated_data_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point every framework data path at a per-test temporary directory."""
    data_home = tmp_path / "bugbountai_home"
    data_home.mkdir(parents=True, exist_ok=True, mode=0o700)
    data_home.chmod(0o700)
    monkeypatch.setenv(DATA_HOME_ENV, str(data_home))
    return data_home


@pytest.fixture(autouse=True)
def isolated_knowledge_base(
    isolated_data_home: Path, monkeypatch: pytest.MonkeyPatch
):
    """Give every test a fresh, empty knowledge base in the temporary home."""
    KnowledgeBase.reset_instance()
    kb = KnowledgeBase(data_dir=str(isolated_data_home / "knowledge"))
    monkeypatch.setattr(KnowledgeBase, "get_instance", classmethod(lambda cls: kb))
    yield kb
    KnowledgeBase.reset_instance()
