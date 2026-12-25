from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

import agents.coordinator as coordinator
import security.audit_logger as audit_logger
from agents.log_agent import IncidentReport


APP = str(Path(__file__).parent.parent / "app.py")


def open_dashboard(monkeypatch, tmp_path, recommendation):
    """Run the dashboard with fake agents and a temporary audit log."""
    monkeypatch.setattr(audit_logger, "AUDIT_FILE", tmp_path / "audit.jsonl")
    monkeypatch.setattr(coordinator, "analyze_logs", lambda logs: IncidentReport(
        incident_type="Database Failure",
        severity="High",
        root_cause="Timeout",
        evidence=["ERROR Database connection timeout"],
        recommendation="Investigate",
        risk="High",
    ))
    monkeypatch.setattr(coordinator, "research_incident",
                        lambda incident: {"findings": ["Timeout"]})
    monkeypatch.setattr(coordinator, "create_remediation_plan",
                        lambda incident, research: {
                            "incident_type": "Database Failure",
                            "recommended_actions": [recommendation],
                            "risk_level": "High",
                            "actions": [{"action": "restart_service",
                                         "target": "mysql"}],
                        })

    app = AppTest.from_file(APP, default_timeout=30).run()
    app.selectbox[0].select("database_error.log").run()
    app.button[0].click().run()
    assert not app.exception
    return app


def labels(app):
    return [button.label for button in app.button]


def test_accepted_review_still_needs_action_approval(monkeypatch, tmp_path):
    app = open_dashboard(monkeypatch, tmp_path, "Read https://unknown.example/fix")
    assert "Accept plan" in labels(app)
    assert "Approve" not in labels(app)

    app.button(key="review_accept").click().run()

    assert "Approve" in labels(app)
    assert app.session_state.outcomes == []


def test_discarded_review_runs_nothing(monkeypatch, tmp_path):
    app = open_dashboard(monkeypatch, tmp_path, "Read https://unknown.example/fix")

    app.button(key="review_discard").click().run()

    assert app.session_state.result["status"] == "review_rejected"
    assert app.session_state.outcomes == []
    assert "Approve" not in labels(app)


def test_blocked_plan_has_no_buttons(monkeypatch, tmp_path):
    app = open_dashboard(monkeypatch, tmp_path, "Run rm -rf /var/lib/mysql")

    assert app.session_state.result["status"] == "blocked_output"
    assert labels(app) == ["Analyse"]