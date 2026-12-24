
import pytest

from agents.research_agent import (
    research_incident,
    structured_llm,
    ResearchReport
)


def test_empty_report():
    with pytest.raises(ValueError):
        research_incident(None)


def test_whitespace_report():
    with pytest.raises(ValueError):
        research_incident("   ")


def test_invalid_report_type():
    with pytest.raises(TypeError):
        research_incident(123)


def test_successful_research(monkeypatch):
    expected = ResearchReport(
        incident_type="Database Connection Failure",
        findings=["Database connection timeout"],
        possible_causes=["Database server unavailable"],
        troubleshooting_steps=["Check database connectivity"],
        sources=["Official database documentation"],
        confidence="High"
    )

    def fake_invoke(self, prompt, *args, **kwargs):
        return expected

    monkeypatch.setattr(
        type(structured_llm),
        "invoke",
        fake_invoke
    )

    result = research_incident(
        "Database connection timeout"
    )

    assert result.incident_type == "Database Connection Failure"
    assert result.confidence == "High"
    assert len(result.findings) > 0
    assert len(result.troubleshooting_steps) > 0
