import pytest

from agents import knowledge


@pytest.fixture(autouse=True)
def empty_knowledge_folder(monkeypatch, tmp_path):
    """Keep tests independent of pages downloaded on this computer."""
    monkeypatch.setattr(knowledge, "KNOWLEDGE_DIR", tmp_path / "knowledge")
