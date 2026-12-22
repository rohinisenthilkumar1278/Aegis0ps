import pytest
from security import audit_logger


@pytest.fixture(autouse=True)
def temp_audit_file(tmp_path, monkeypatch):
    monkeypatch.setattr(audit_logger, "AUDIT_FILE", tmp_path / "audit.jsonl")