from security.human_approval import run_action


def never_ask(_):
    raise AssertionError("should not ask the human")


def test_blocked_action_never_asks():
    assert run_action("run_shell", "rm -rf /", never_ask)["status"] == "blocked"


def test_approved_action_executes():
    r = run_action("restart_service", "mysql", lambda _: "yes")
    assert r["status"] == "executed" and r["approval"] == "human"


def test_rejected_action_not_executed():
    assert run_action("restart_service", "mysql", lambda _: "no")["status"] == "rejected"


def test_empty_answer_is_rejection():
    assert run_action("restart_service", "mysql", lambda _: "")["status"] == "rejected"


def test_readonly_skips_approval():
    r = run_action("view_logs", "normal.log", never_ask)
    assert r["status"] == "executed" and r["approval"] == "not_needed"