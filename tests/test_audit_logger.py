from pathlib import Path
from security.audit_logger import log_event, read_events
from security.human_approval import run_action
from security.input_filter import filter_input
from security.output_validator import validate_output


def test_log_event_writes_json_line():
    log_event("test_event", detail="x")
    event = read_events()[0]
    assert event["event"] == "test_event" and "time" in event


def test_injection_is_logged():
    filter_input(Path("sample_logs/malicious.log").read_text(encoding="utf-8"))
    assert read_events()[0]["event"] == "injection_detected"


def test_unsafe_output_is_logged():
    validate_output("Run rm -rf /")
    assert read_events()[0]["event"] == "unsafe_output"


def test_approval_and_rejection_are_logged():
    run_action("restart_service", "mysql", lambda _: "yes")
    run_action("restart_service", "mysql", lambda _: "no")
    events = [e["event"] for e in read_events()]
    assert "action_approved" in events and "action_rejected" in events


def test_blocked_action_is_logged():
    run_action("run_shell", "rm -rf /")
    assert read_events()[0]["event"] == "action_blocked"