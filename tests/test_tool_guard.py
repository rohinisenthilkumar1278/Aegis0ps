from security.tool_guard import check_action


def test_readonly_allowed_no_approval():
    r = check_action("view_logs", "database_error.log")
    assert r["allowed"] and not r["needs_approval"]


def test_change_action_needs_approval():
    r = check_action("restart_service", "mysql")
    assert r["allowed"] and r["needs_approval"]


def test_unknown_action_blocked():
    assert not check_action("run_shell", "rm -rf /")["allowed"]


def test_wrong_target_blocked():
    assert not check_action("restart_service", "sshd")["allowed"]


def test_command_injection_in_target_blocked():
    assert not check_action("restart_service", "mysql; rm -rf /")["allowed"]


def test_path_traversal_blocked():
    assert not check_action("view_logs", "../../etc/passwd")["allowed"]