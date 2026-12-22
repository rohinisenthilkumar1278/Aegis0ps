from security.audit_logger import log_event
from security.tool_guard import check_action


def run_action(action, target, ask=input):
    check = check_action(action, target)
    if not check["allowed"]:
        log_event("action_blocked", action=action, target=target, reason=check["reason"])
        return {"status": "blocked", "reason": check["reason"]}

    approval = "not_needed"
    if check["needs_approval"]:
        log_event("action_proposed", action=action, target=target)
        print(f"\nProposed action: {action} on {target}")
        answer = ask("Approve? (yes/no): ").strip().lower()
        if answer not in ("y", "yes"):
            log_event("action_rejected", action=action, target=target)
            return {"status": "rejected", "reason": "rejected by human"}
        log_event("action_approved", action=action, target=target)
        approval = "human"

    print(f"[SIMULATED] {action} on {target}")
    log_event("action_executed", action=action, target=target, approval=approval, simulated=True)
    return {"status": "executed", "simulated": True, "approval": approval}