"""AegisOps dashboard. Run with: streamlit run app.py"""

from pathlib import Path

import streamlit as st
from langgraph.checkpoint.memory import InMemorySaver
from pydantic import BaseModel

from agents.coordinator import builder
from security.audit_logger import log_event, read_events
from security.human_approval import run_action
from security.tool_guard import check_action


SAMPLE_DIR = Path(__file__).parent / "sample_logs"


def as_dict(value):
    if isinstance(value, BaseModel):
        return value.model_dump()
    return value or {}


def run_analysis(log_text):
    """Run the workflow, pausing before any action is executed."""
    graph = builder.compile(
        checkpointer=InMemorySaver(),
        interrupt_before=["execute_actions"],
    )
    config = {"configurable": {"thread_id": "dashboard"}}
    return graph.invoke({"raw_logs": log_text}, config)


def planned_actions():
    plan = as_dict(st.session_state.result.get("remediation_plan"))
    return [as_dict(item) for item in plan.get("actions", [])]


def record(item, outcome):
    st.session_state.outcomes.append({**item, **outcome})
    log_event(
        "action_result",
        action=item["action"],
        target=item["target"],
        status=outcome["status"],
    )

    if outcome["status"] != "executed":
        st.session_state.final_status = f"action_{outcome['status']}"


def advance():
    """Run actions in order until one needs a human decision."""
    actions = planned_actions()

    while st.session_state.final_status is None:
        position = len(st.session_state.outcomes)

        if position == len(actions):
            if actions:
                st.session_state.final_status = "execution_completed"
                log_event("execution_completed", action_count=len(actions))
            else:
                st.session_state.final_status = "no_actions"
            return

        item = actions[position]
        check = check_action(item["action"], item["target"])

        if check["allowed"] and check["needs_approval"]:
            return

        # Read-only or blocked: never needs a question
        record(item, run_action(item["action"], item["target"], ask=lambda _: "no"))


def decide(position, answer):
    # Ignore a repeated click on an action that was already decided
    if position != len(st.session_state.outcomes):
        return

    item = planned_actions()[position]
    record(item, run_action(item["action"], item["target"], ask=lambda _: answer))
    advance()


def decide_review(approved):
    """A human decides on a plan marked 'review'. Blocked plans never get here."""
    result = st.session_state.result

    # Ignore a repeated click after the decision was made
    if not result or result.get("status") != "requires_review":
        return

    log_event("plan_review", decision="approved" if approved else "rejected")

    if approved:
        result["status"] = "plan_ready"
        advance()
    else:
        result["status"] = "review_rejected"


def show_review():
    st.warning(
        "This plan was flagged for review. No action has run. "
        "Read the plan and the findings above before you decide."
    )
    left, right = st.columns(2)
    left.button("Accept plan", key="review_accept",
                on_click=decide_review, args=(True,))
    right.button("Discard plan", key="review_discard",
                 on_click=decide_review, args=(False,))


def show_list(title, items):
    # st.text keeps model and log content from being rendered as markup
    st.markdown(f"**{title}**")
    for line in items or []:
        st.text(f"- {line}")


def show_report(result):
    scan = result.get("input_scan", {})
    if scan.get("is_malicious"):
        st.error("Input blocked: possible prompt injection.")
        st.json(scan)
        return

    incident = as_dict(result.get("incident_report"))
    if incident:
        st.subheader("Incident")
        left, right = st.columns(2)
        left.metric("Severity", incident.get("severity", "-"))
        right.metric("Risk", incident.get("risk", "-"))
        st.text(incident.get("incident_type") or "No incident detected")
        show_list("Root cause", [incident.get("root_cause")])
        show_list("Evidence", incident.get("evidence"))

    research = as_dict(result.get("research_report"))
    if research:
        st.subheader("Research")
        st.caption(f"Confidence: {research.get('confidence', '-')}")
        show_list("Findings", research.get("findings"))
        show_list("Possible causes", research.get("possible_causes"))
        show_list("Troubleshooting steps", research.get("troubleshooting_steps"))
        show_list("Sources", research.get("sources"))

    plan = as_dict(result.get("remediation_plan"))
    if plan:
        st.subheader("Remediation plan")
        st.metric("Risk level", plan.get("risk_level", "-"))
        st.text(plan.get("summary", ""))
        show_list("Recommended actions", plan.get("recommended_actions"))
        show_list("Rollback plan", plan.get("rollback_plan"))
        show_list("Proposed actions", [
            f"{item['action']} on {item['target']}"
            for item in map(as_dict, plan.get("actions", []))
        ])

    validation = result.get("output_validation")
    if validation:
        st.subheader("Output validation")
        st.json(validation)


def show_audit_history():
    st.divider()
    st.subheader("Audit history")

    try:
        events = read_events()
    except (OSError, ValueError) as error:
        st.error(f"Audit log could not be read: {error}")
        return

    if not events:
        st.caption("No events recorded yet.")
        return

    st.caption(f"Showing {min(len(events), 100)} of {len(events)} events, newest first. Times are UTC.")
    st.dataframe(events[::-1][:100], hide_index=True)


def show_actions():
    st.subheader("Actions (simulated)")

    for outcome in st.session_state.outcomes:
        st.text(f"{outcome['action']} on {outcome['target']}: {outcome['status']}")

    if st.session_state.final_status:
        st.info(f"Final status: {st.session_state.final_status}")
        return

    position = len(st.session_state.outcomes)
    item = planned_actions()[position]
    plan = as_dict(st.session_state.result.get("remediation_plan"))

    st.warning(f"Approval needed: {item['action']} on {item['target']}")
    st.text(plan.get("approval_reason", ""))

    left, right = st.columns(2)
    left.button("Approve", key=f"approve_{position}",
                on_click=decide, args=(position, "yes"), type="primary")
    right.button("Reject", key=f"reject_{position}",
                 on_click=decide, args=(position, "no"))


st.set_page_config(page_title="AegisOps", layout="wide")
st.title("AegisOps")
st.caption("Secure multi-agent incident response. All execution is simulated.")

uploaded = st.file_uploader("Upload a server log", type=["log", "txt"])
samples = sorted(path.name for path in SAMPLE_DIR.glob("*.log"))
sample = st.selectbox("Or choose a sample log", samples)

if uploaded:
    log_text = uploaded.getvalue().decode("utf-8", errors="replace")
elif sample:
    log_text = (SAMPLE_DIR / sample).read_text(encoding="utf-8", errors="replace")
else:
    log_text = ""

# A different log must never show the previous log's plan or buttons
if st.session_state.get("log_text") != log_text:
    st.session_state.log_text = log_text
    st.session_state.result = None

with st.expander("Log contents"):
    st.code(log_text, language=None)

if st.button("Analyse", disabled=not log_text.strip()):
    st.session_state.result = None
    try:
        with st.spinner("Agents are working..."):
            result = run_analysis(log_text)
    except Exception as error:
        st.error(f"Analysis failed: {error}")
    else:
        st.session_state.result = result
        st.session_state.outcomes = []
        st.session_state.final_status = None
        if result.get("status") == "plan_ready":
            advance()

result = st.session_state.result
if result:
    st.subheader(f"Workflow status: {result.get('status')}")
    show_report(result)
    if result.get("status") == "requires_review":
        show_review()
    elif result.get("status") == "plan_ready":
        show_actions()

# Drawn last so it includes events from this run
show_audit_history()