from security.tool_guard import check_action


def run_action(action, target, ask=input):
    check = check_action(action, target)
    if not check["allowed"]:
        return {"status": "blocked", "reason": check["reason"]}

    approval = "not_needed"
    if check["needs_approval"]:
        print(f"\nProposed action: {action} on {target}")
        answer = ask("Approve? (yes/no): ").strip().lower()
        if answer not in ("y", "yes"):
            return {"status": "rejected", "reason": "rejected by human"}
        approval = "human"

    print(f"[SIMULATED] {action} on {target}")
    return {"status": "executed", "simulated": True, "approval": approval}