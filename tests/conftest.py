import pytest
from security import audit_logger


@pytest.fixture(autouse=True)
def temp_audit_file(tmp_path, monkeypatch):
    monkeypatch.setattr(audit_logger, "AUDIT_FILE", tmp_path / "audit.jsonl")

import pytest

from agents import knowledge


@pytest.fixture(autouse=True)
def empty_knowledge_folder(monkeypatch, tmp_path):
    """Keep tests independent of pages downloaded on this computer."""
    monkeypatch.setattr(knowledge, "KNOWLEDGE_DIR", tmp_path / "knowledge")
