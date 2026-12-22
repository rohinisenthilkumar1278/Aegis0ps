import re

ALLOWED_ACTIONS = {
    "check_service_status": {"mysql", "postgresql", "nginx", "apache"},
    "view_logs": {"database_error.log", "server_crash.log", "normal.log"},
    "restart_service": {"mysql", "postgresql", "nginx", "apache"},
    "increase_connection_pool": {"mysql", "postgresql"},
    "clear_temp_files": {"/tmp/app_cache"},
}
READ_ONLY = {"check_service_status", "view_logs"}
SAFE_TARGET = re.compile(r"[\w./-]+")  # space ; | & $ ` ellaam illa


def check_action(action, target):
    action = str(action).strip().lower()
    target = str(target).strip()
    if action not in ALLOWED_ACTIONS:
        return {"allowed": False, "reason": f"action '{action}' not in allowlist"}
    if not SAFE_TARGET.fullmatch(target):
        return {"allowed": False, "reason": "target has unsafe characters"}
    if target not in ALLOWED_ACTIONS[action]:
        return {"allowed": False, "reason": f"target '{target}' not allowed for {action}"}
    return {"allowed": True, "needs_approval": action not in READ_ONLY, "reason": "ok"}