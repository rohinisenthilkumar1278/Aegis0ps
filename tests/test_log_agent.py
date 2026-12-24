
import pytest
from agents.log_agent import analyze_logs, structured_llm
from agents.log_agent import IncidentReport


def test_empty_logs():
    with pytest.raises(ValueError):
        analyze_logs("")


def test_whitespace_logs():
    with pytest.raises(ValueError):
        analyze_logs("   ")


def mock_gemini(monkeypatch, response):
    def fake_invoke(self, prompt, *args, **kwargs):
        return response

    monkeypatch.setattr(
        type(structured_llm),
        "invoke",
        fake_invoke
    )


def test_database_incident(monkeypatch):
    logs = """
    ERROR Database connection timeout
    WARNING Retrying database connection
    ERROR Connection failed after multiple attempts
    """

    mock_gemini(
        monkeypatch,
        IncidentReport(
            incident_type="Database Connection Failure",
            severity="High",
            root_cause="Database connection timeout",
            evidence=["Connection timeout", "Connection failed"],
            recommendation="Check database connectivity",
            risk="High"
        )
    )

    result = analyze_logs(logs)

    assert result.incident_type is not None
    assert result.severity == "High"
    assert len(result.evidence) > 0
    assert result.recommendation != ""


def test_normal_operation(monkeypatch):
    logs = """
    INFO Server starting
    INFO Application loaded successfully
    INFO Database connected
    INFO Health check passed
    """

    mock_gemini(
        monkeypatch,
        IncidentReport(
            incident_type=None,
            severity="Low",
            root_cause="No incident detected",
            evidence=["Health check passed"],
            recommendation="Continue monitoring",
            risk="Low"
        )
    )

    result = analyze_logs(logs)

    assert result.incident_type is None
    assert result.severity == "Low"
    assert result.risk == "Low"
    assert len(result.evidence) > 0


def test_server_crash(monkeypatch):
    logs = """
    ERROR Out of memory
    CRITICAL Application process terminated
    ERROR Server unavailable
    """

    mock_gemini(
        monkeypatch,
        IncidentReport(
            incident_type="Server Crash",
            severity="Critical",
            root_cause="Out of memory",
            evidence=["Application process terminated"],
            recommendation="Investigate memory usage",
            risk="High"
        )
    )

    result = analyze_logs(logs)

    assert result.incident_type is not None
    assert result.severity in ["High", "Critical"]
    assert len(result.evidence) > 0
    assert result.recommendation != ""
