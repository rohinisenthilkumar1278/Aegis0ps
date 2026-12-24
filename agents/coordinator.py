
from typing import TypedDict, Any
import json

from langgraph.graph import StateGraph, START, END

from security.input_filter import filter_input
from security.output_validator import validate_output
from security.human_approval import run_action
from security.audit_logger import log_event

from agents.log_agent import analyze_logs
from agents.research_agent import research_incident
from agents.planning_agent import create_remediation_plan


def audit(event, **details):
    """Record important workflow events in the audit log."""
    log_event(event, **details)


# ==========================================
# 1. WORKFLOW STATE
# ==========================================

class AegisState(TypedDict, total=False):
    raw_logs: str
    filtered_logs: str
    input_scan: dict

    incident_report: Any

    research_report: Any
    filtered_research: str
    research_scan: dict

    remediation_plan: Any
    output_validation: dict

    action_results: list
    status: str
    error: str


# ==========================================
# 2. INPUT SECURITY
# ==========================================

def input_security_node(state: AegisState):
    result = filter_input(state["raw_logs"])

    audit(
        "input_scan",
        malicious=result["scan"]["is_malicious"],
        risk_score=result["scan"]["risk_score"],
        findings_count=len(result["scan"]["findings"])
    )

    return {
        "filtered_logs": result["safe_text"],
        "input_scan": result["scan"]
    }


def check_input_node(state: AegisState):
    if state["input_scan"]["is_malicious"]:
        audit("input_blocked")
        return {"status": "blocked_input"}

    audit("input_accepted")
    return {"status": "input_safe"}


# ==========================================
# 3. LOG ANALYSIS
# ==========================================

def log_analysis_node(state: AegisState):
    incident = analyze_logs(state["filtered_logs"])

    return {
        "incident_report": incident
    }


def check_incident_node(state: AegisState):
    incident = state["incident_report"]

    if not incident.incident_type:
        audit("no_incident_detected")
        return {"status": "no_incident"}

    audit(
        "incident_detected",
        incident_type=incident.incident_type
    )

    return {"status": "incident_found"}


# ==========================================
# 4. RESEARCH
# ==========================================

def research_node(state: AegisState):
    research = research_incident(
        state["incident_report"]
    )

    audit(
        "research_completed",
        incident_type=state["incident_report"].incident_type
    )

    return {
        "research_report": research
    }


# Filter retrieved research before using it
# in the Planning Agent.

def research_security_node(state: AegisState):
    research = state["research_report"]

    if hasattr(research, "model_dump_json"):
        research_text = research.model_dump_json()
    else:
        research_text = str(research)

    result = filter_input(research_text)

    audit(
        "research_scan",
        malicious=result["scan"]["is_malicious"],
        risk_score=result["scan"]["risk_score"],
        findings_count=len(result["scan"]["findings"])
    )

    return {
        "filtered_research": result["safe_text"],
        "research_scan": result["scan"]
    }


def check_research_node(state: AegisState):
    if state["research_scan"]["is_malicious"]:
        audit(
            "research_blocked",
            risk_score=state["research_scan"]["risk_score"],
            findings_count=len(state["research_scan"]["findings"])
        )

        return {"status": "blocked_research"}

    audit("research_accepted")

    return {"status": "research_safe"}


# ==========================================
# 5. REMEDIATION PLANNING
# ==========================================

def planning_node(state: AegisState):
    plan = create_remediation_plan(
        state["incident_report"],
        state["filtered_research"]
    )

    if isinstance(plan, dict):
        incident_type = plan.get("incident_type")
        risk_level = plan.get("risk_level")
        actions = plan.get("actions", [])
    else:
        incident_type = getattr(plan, "incident_type", None)
        risk_level = getattr(plan, "risk_level", None)
        actions = getattr(plan, "actions", [])

    audit(
        "remediation_plan_created",
        incident_type=incident_type,
        risk_level=risk_level,
        action_count=len(actions)
    )

    return {
        "remediation_plan": plan
    }


# ==========================================
# 6. OUTPUT SECURITY
# ==========================================

def output_security_node(state: AegisState):
    plan = state["remediation_plan"]

    if hasattr(plan, "model_dump_json"):
        plan_text = plan.model_dump_json()

    elif isinstance(plan, dict):
        plan_text = json.dumps(plan)

    else:
        plan_text = str(plan)

    validation = validate_output(plan_text)

    if validation["status"] == "block":
        workflow_status = "blocked_output"

    elif validation["status"] == "review":
        workflow_status = "requires_review"

    else:
        workflow_status = "plan_ready"

    audit(
        "output_validation",
        validation_status=validation["status"],
        risk_score=validation["risk_score"],
        findings_count=len(validation["findings"]),
        workflow_status=workflow_status
    )

    return {
        "output_validation": validation,
        "status": workflow_status
    }


# ==========================================
# 7. SAFE ACTION EXECUTION
# ==========================================

def execute_actions_node(state: AegisState):
    plan = state["remediation_plan"]

    if hasattr(plan, "actions"):
        actions = plan.actions

    elif isinstance(plan, dict):
        actions = plan.get("actions", [])

    else:
        actions = []

    # No actions available
    if not actions:
        audit("no_actions_available")

        return {
            "action_results": [],
            "status": "no_actions"
        }

    results = []

    for item in actions:

        if hasattr(item, "model_dump"):
            action_data = item.model_dump()

        elif isinstance(item, dict):
            action_data = item

        else:
            audit("invalid_action", reason="Invalid action format")

            return {
                "action_results": results,
                "status": "invalid_action"
            }

        # Validate structured action request
        if not isinstance(action_data, dict):
            audit("invalid_action", reason="Action is not a dictionary")

            return {
                "action_results": results,
                "status": "invalid_action"
            }

        if not all(
            key in action_data
            for key in ("action", "target")
        ):
            audit("invalid_action", reason="Missing action or target")

            return {
                "action_results": results,
                "status": "invalid_action"
            }

        action = action_data["action"]
        target = action_data["target"]

        # Tool Guard and Human Approval
        result = run_action(action, target)

        # Validate action handler response
        if not isinstance(result, dict):
            audit(
                "action_failed",
                action=action,
                target=target,
                reason="Invalid response from action handler"
            )

            return {
                "action_results": results,
                "status": "action_failed"
            }

        results.append(result)

        action_status = result.get("status")

        # Record action outcome
        audit(
            "action_result",
            action=action,
            target=target,
            status=action_status,
            approval=result.get("approval"),
            simulated=result.get("simulated", False),
            reason=result.get("reason")
        )

        # Record human approval
        if result.get("approval") == "human":
            audit(
                "action_approval_granted",
                action=action,
                target=target
            )

        # Handle rejection
        if action_status == "rejected":
            audit(
                "action_rejected",
                action=action,
                target=target
            )

            return {
                "action_results": results,
                "status": "action_rejected"
            }

        # Handle blocked action
        if action_status == "blocked":
            audit(
                "action_blocked",
                action=action,
                target=target
            )

            return {
                "action_results": results,
                "status": "action_blocked"
            }

        # Handle failed action
        if action_status != "executed":
            audit(
                "action_failed",
                action=action,
                target=target
            )

            return {
                "action_results": results,
                "status": "action_failed"
            }

    audit(
        "execution_completed",
        action_count=len(results)
    )

    return {
        "action_results": results,
        "status": "execution_completed"
    }


# ==========================================
# 8. WORKFLOW ROUTING
# ==========================================

def route_after_input(state: AegisState):
    if state["status"] == "blocked_input":
        return "finish"

    return "analyze"


def route_after_analysis(state: AegisState):
    if state["status"] == "no_incident":
        return "finish"

    return "research"


def route_after_research(state: AegisState):
    if state["status"] == "blocked_research":
        return "finish"

    return "planning"


def route_after_validation(state: AegisState):
    if state["status"] != "plan_ready":
        return "finish"

    return "execute"


# ==========================================
# 9. BUILD LANGGRAPH WORKFLOW
# ==========================================

builder = StateGraph(AegisState)

# Register nodes
builder.add_node("input_security", input_security_node)
builder.add_node("check_input", check_input_node)

builder.add_node("log_analysis", log_analysis_node)
builder.add_node("check_incident", check_incident_node)

builder.add_node("research", research_node)
builder.add_node("research_security", research_security_node)
builder.add_node("check_research", check_research_node)

builder.add_node("planning", planning_node)
builder.add_node("output_security", output_security_node)

builder.add_node("execute_actions", execute_actions_node)


# Connect nodes
builder.add_edge(START, "input_security")
builder.add_edge("input_security", "check_input")

builder.add_conditional_edges(
    "check_input",
    route_after_input,
    {
        "finish": END,
        "analyze": "log_analysis"
    }
)

builder.add_edge("log_analysis", "check_incident")

builder.add_conditional_edges(
    "check_incident",
    route_after_analysis,
    {
        "finish": END,
        "research": "research"
    }
)

builder.add_edge("research", "research_security")
builder.add_edge("research_security", "check_research")

builder.add_conditional_edges(
    "check_research",
    route_after_research,
    {
        "finish": END,
        "planning": "planning"
    }
)

builder.add_edge("planning", "output_security")

builder.add_conditional_edges(
    "output_security",
    route_after_validation,
    {
        "finish": END,
        "execute": "execute_actions"
    }
)

builder.add_edge("execute_actions", END)


# Compile graph
aegis_graph = builder.compile()


# ==========================================
# 10. MAIN WORKFLOW FUNCTION
# ==========================================

def run_aegisops(log_text: str):

    if not isinstance(log_text, str):
        raise TypeError(
            "Log input must be a string."
        )

    if not log_text.strip():
        raise ValueError(
            "Log input cannot be empty."
        )

    try:
        result = aegis_graph.invoke(
            {"raw_logs": log_text}
        )

        return result

    except Exception as error:
        raise RuntimeError(
            f"AegisOps workflow failed: {error}"
        ) from error
