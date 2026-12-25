from agents.planning_agent import (
    RemediationPlan,
    create_remediation_plan,
    structured_llm
)


def plan_for(monkeypatch, evidence):
    proposed = RemediationPlan(
        incident_type="Database Connection Failure",
        summary="Database problem",
        recommended_actions=["Increase the connection pool"],
        risk_level="High",
        requires_approval=True,
        approval_reason="Changes configuration",
        rollback_plan=["Revert the pool size"],
        confidence="Medium",
        actions=[
            {"action": "check_service_status", "target": "mysql"},
            {"action": "increase_connection_pool", "target": "mysql"}
        ]
    )

    monkeypatch.setattr(
        type(structured_llm),
        "invoke",
        lambda self, prompt, *args, **kwargs: proposed
    )

    return create_remediation_plan(
        {"evidence": evidence}, "research text"
    )


def action_names(plan):
    return [item.action for item in plan.actions]


def test_timeout_does_not_allow_pool_increase(monkeypatch):
    plan = plan_for(monkeypatch, ["ERROR Database connection timeout"])

    assert action_names(plan) == ["check_service_status"]
    assert plan.requires_approval is False


def test_too_many_connections_allows_pool_increase(monkeypatch):
    plan = plan_for(monkeypatch, ["ERROR Too many connections"])

    assert "increase_connection_pool" in action_names(plan)
    assert plan.requires_approval is True


def test_pool_exhausted_allows_pool_increase(monkeypatch):
    plan = plan_for(monkeypatch, ["ERROR Connection pool exhausted"])

    assert "increase_connection_pool" in action_names(plan)