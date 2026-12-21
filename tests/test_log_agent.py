
import pytest
from agents.log_agent import analyze_logs


def test_empty_logs():
    with pytest.raises(ValueError):
        analyze_logs("")


def test_whitespace_logs():
    with pytest.raises(ValueError):
        analyze_logs("   ")



def test_database_incident():
    logs = """
    2026-12-21 10:30:20 ERROR Database connection timeout
    2026-12-21 10:30:25 WARNING Retrying database connection
    2026-12-21 10:30:30 ERROR Connection failed after multiple attempts
    """

    result = analyze_logs(logs)

    assert result.incident_type is not None
    assert result.severity in ["Low", "Medium", "High", "Critical"]
    assert len(result.evidence) > 0
    assert result.recommendation != ""



def test_normal_operation():
    logs = """
    2026-12-21 12:00:00 INFO Server starting
    2026-12-21 12:00:05 INFO Application loaded successfully
    2026-12-21 12:00:10 INFO Database connected
    2026-12-21 12:00:15 INFO Health check passed
    2026-12-21 12:00:20 INFO Server running normally
    """

    result = analyze_logs(logs)

    assert result.incident_type is None
    assert result.severity == "Low"
    assert result.risk == "Low"
    assert len(result.evidence) > 0


def test_server_crash():
    logs = """
    2026-12-21 11:00:00 INFO Server starting
    2026-12-21 11:00:10 ERROR Out of memory
    2026-12-21 11:00:12 CRITICAL Application process terminated
    2026-12-21 11:00:15 ERROR Server unavailable
    """

    result = analyze_logs(logs)

    assert result.incident_type is not None
    assert result.severity in ["High", "Critical"]
    assert len(result.evidence) > 0
    assert result.recommendation != ""

