"""AegisOps dashboard. Run with: streamlit run app.py"""

from base64 import b64encode
from html import escape
from pathlib import Path

import pandas as pd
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


def card(label, value, color="#e6edf0"):
    # st.html does not process markdown, and every value is escaped
    st.html(
        f'<div class="kpi"><div class="kpi-label">{escape(str(label))}</div>'
        f'<div class="kpi-value" style="color:{color}">{escape(str(value))}</div></div>'
    )


def show_list(title, items):
    rows = "".join(f"<li>{escape(str(line))}</li>" for line in items or [] if line)
    if rows:
        st.html(f'<div class="list-title">{escape(title)}</div><ul class="list">{rows}</ul>')


def show_kpis():
    try:
        names = [event.get("event") for event in read_events()]
    except (OSError, ValueError):
        names = []

    totals = (
        ("Logs scanned", "input_scan", "#2dd4bf"),
        ("Attacks blocked", "input_blocked", "#f87171"),
        ("Actions approved", "action_approved", "#4ade80"),
        ("Actions rejected", "action_rejected", "#fbbf24"),
    )
    for column, (label, event, color) in zip(st.columns(4), totals):
        with column:
            card(label, names.count(event), color)
    st.caption("Totals come from the audit log.")


def pipeline_states(result):
    """Return the state of each stage: done, wait, stop or idle."""
    states = ["idle"] * 6
    if not result:
        return states

    status = result.get("status")
    if status == "blocked_input":
        states[0] = "stop"
    elif status == "no_incident":
        states[:2] = ["done"] * 2
    elif status == "blocked_research":
        states[:3] = ["done", "done", "stop"]
    elif status == "blocked_output":
        states[:5] = ["done"] * 4 + ["stop"]
    elif status == "requires_review":
        states[:5] = ["done"] * 4 + ["wait"]
    elif status == "review_rejected":
        states[:5] = ["done"] * 4 + ["stop"]
    elif status == "plan_ready":
        final = st.session_state.get("final_status")
        last = "wait" if final is None else "done"
        if final in ("action_rejected", "action_blocked"):
            last = "stop"
        states = ["done"] * 5 + [last]
    return states


def show_svg(svg):
    data = b64encode(svg.encode("utf-8")).decode("ascii")
    st.html(f'<img style="width:100%" src="data:image/svg+xml;base64,{data}">')


def show_topology(result):
    """Draw the workflow as a network, coloured by how far this run got."""
    colors = {"done": "#2dd4bf", "wait": "#fbbf24", "stop": "#f87171", "idle": "#3a4a52"}
    states = pipeline_states(result)
    final = st.session_state.get("final_status")
    executed = "done" if result and final == "execution_completed" else "idle"
    start = "done" if result else "idle"

    nodes = [
        ("Server log", 60, 150, start),
        ("Input security", 190, 150, states[0]),
        ("Log analysis", 320, 70, states[1]),
        ("Research", 450, 150, states[2]),
        ("Planning", 580, 70, states[3]),
        ("Output check", 710, 150, states[4]),
        ("Approval", 840, 70, states[5]),
        ("Execution", 950, 150, executed),
    ]

    parts = ['<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1020 230" '
             'font-family="sans-serif">']

    for (_, x1, y1, _), (_, x2, y2, state) in zip(nodes, nodes[1:]):
        dash = ' stroke-dasharray="5 6"' if state == "idle" else ""
        middle = (x1 + x2) / 2
        parts.append(
            f'<path d="M{x1},{y1} C{middle},{y1} {middle},{y2} {x2},{y2}" fill="none" '
            f'stroke="{colors[state]}" stroke-width="3"{dash}/>'
        )

    for name, x, y, state in nodes:
        color = colors[state]
        parts.append(
            f'<circle cx="{x}" cy="{y}" r="30" fill="{color}" opacity="0.18"/>'
            f'<circle cx="{x}" cy="{y}" r="20" fill="#0a0f12" stroke="{color}" stroke-width="3"/>'
            f'<circle cx="{x}" cy="{y}" r="7" fill="{color}"/>'
            f'<text x="{x}" y="{y + 52}" fill="#e6edf0" font-size="14" '
            f'text-anchor="middle">{name}</text>'
        )

    parts.append("</svg>")
    show_svg("".join(parts))


def show_gauge(title, score):
    """Half-circle gauge for a risk score from 0 to 100."""
    score = max(0, min(int(score), 100))
    color = "#f87171" if score >= 50 else "#fbbf24" if score >= 20 else "#2dd4bf"
    arc = "M20,110 A90,90 0 0 1 200,110"
    show_svg(
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 220 150" '
        'font-family="sans-serif" text-anchor="middle">'
        f'<path d="{arc}" fill="none" stroke="#1f2d34" stroke-width="16"/>'
        f'<path d="{arc}" fill="none" stroke="{color}" stroke-width="16" '
        f'pathLength="100" stroke-dasharray="{score} 100"/>'
        f'<text x="110" y="100" fill="#e6edf0" font-size="34">{score}</text>'
        f'<text x="110" y="140" fill="#8aa0a9" font-size="14">{escape(title)}</text>'
        "</svg>"
    )


def show_charts():
    try:
        events = read_events()
    except (OSError, ValueError):
        return

    names = {
        "input_scan": "Scanned",
        "input_blocked": "Blocked",
        "action_approved": "Approved",
        "action_rejected": "Rejected",
    }
    rows = [
        {"time": event.get("time", "")[:13], "type": names[event.get("event")]}
        for event in events
        if event.get("event") in names
    ]
    if not rows:
        return

    frame = pd.DataFrame(rows)
    hourly = pd.crosstab(frame["time"], frame["type"])
    hourly = hourly.reindex(columns=list(names.values()), fill_value=0).tail(12)
    hourly.index = [f"{hour[5:10]} {hour[11:]}h" for hour in hourly.index]
    palette = ["#2dd4bf", "#f87171", "#4ade80", "#fbbf24"]

    left, right = st.columns([3, 2])
    with left, st.container(border=True):
        st.markdown("**Activity by hour (UTC)**")
        st.line_chart(hourly, color=palette, height=260)
    with right, st.container(border=True):
        st.markdown("**Totals by type**")
        totals = frame["type"].value_counts().reindex(list(names.values()), fill_value=0)
        st.bar_chart(totals, color="#2dd4bf", height=260)


def show_report(result):
    scan = result.get("input_scan", {})
    if scan.get("is_malicious"):
        st.error("Input blocked: possible prompt injection.")
        with st.container(border=True):
            left, right = st.columns(2)
            with left:
                card("Risk score", scan.get("risk_score", "-"), "#f87171")
            with right:
                card("Findings", len(scan.get("findings", [])), "#f87171")
            show_list("Flagged lines", [
                f"Line {item.get('line')}: {item.get('rule')}"
                for item in scan.get("findings", [])
            ])
        return

    colors = {"Low": "#4ade80", "Medium": "#fbbf24", "High": "#fb923c", "Critical": "#f87171"}
    incident = as_dict(result.get("incident_report"))
    research = as_dict(result.get("research_report"))
    plan = as_dict(result.get("remediation_plan"))

    if incident:
        cards = (
            ("Incident", incident.get("incident_type") or "No incident"),
            ("Severity", incident.get("severity", "-")),
            ("Risk", incident.get("risk", "-")),
            ("Research confidence", research.get("confidence", "-")),
        )
        for column, (label, value) in zip(st.columns([2, 1, 1, 1]), cards):
            with column:
                card(label, value, "#e6edf0" if label == "Research confidence" else colors.get(value, "#e6edf0"))

    left, right = st.columns([3, 2])

    with left, st.container(border=True):
        analysis, findings, remedy, checks = st.tabs(
            ["Analysis", "Research", "Plan", "Output check"])
        with analysis:
            show_list("Root cause", [incident.get("root_cause")])
            show_list("Evidence", incident.get("evidence"))
        with findings:
            show_list("Findings", research.get("findings"))
            show_list("Possible causes", research.get("possible_causes"))
            show_list("Troubleshooting steps", research.get("troubleshooting_steps"))
            show_list("Sources", research.get("sources"))
        with remedy:
            show_list("Summary", [plan.get("summary")])
            show_list("Recommended actions", plan.get("recommended_actions"))
            show_list("Rollback plan", plan.get("rollback_plan"))
            show_list("Proposed actions", [
                f"{item['action']} on {item['target']}"
                for item in map(as_dict, plan.get("actions", []))
            ])
        with checks:
            if result.get("output_validation"):
                st.json(result["output_validation"])

    with right, st.container(border=True):
        if result.get("status") == "requires_review":
            show_review()
        elif result.get("status") == "plan_ready":
            show_actions()
        else:
            st.subheader("Actions")
            st.caption("No actions can run for this result.")


def show_audit_history():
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
st.html("""<style>
.block-container {padding-top: 2.5rem; max-width: 1400px;}
.kpi {background:#11191e; border:1px solid #1f2d34; border-radius:14px; padding:14px 18px;}
.kpi-label {color:#8aa0a9; font-size:.8rem;}
.kpi-value {font-size:1.5rem; font-weight:600; line-height:1.3; margin-top:4px;}
.list-title {color:#2dd4bf; font-weight:600; margin-top:10px;}
.list {color:#e6edf0; margin:6px 0; padding-left:20px; overflow-wrap:anywhere;}
</style>""")

st.title("AegisOps")
st.caption("Secure multi-agent incident response. All execution is simulated.")

with st.sidebar:
    st.header("New analysis")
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

with st.sidebar:
    analyse = st.button("Analyse", disabled=not log_text.strip(),
                        type="primary", width="stretch")
    with st.expander("Log contents"):
        st.code(log_text, language=None)

if analyse:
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

# Placeholders keep the totals and pipeline current after this run's actions
kpi_area = st.container()
pipeline_area = st.container()

result = st.session_state.result
if result:
    st.caption(f"Workflow status: {result.get('status')}")
    show_report(result)
else:
    st.info("Choose a log in the sidebar and click Analyse.")

with kpi_area:
    show_kpis()
with pipeline_area:
    map_column, gauge_column = st.columns([4, 1])
    with map_column, st.container(border=True):
        st.markdown("**Incident response network**")
        show_topology(result)
    with gauge_column, st.container(border=True):
        st.markdown("**Risk scores**")
        scan = (result or {}).get("input_scan") or {}
        checked = (result or {}).get("output_validation") or {}
        show_gauge("Input risk", scan.get("risk_score", 0))
        show_gauge("Output risk", checked.get("risk_score", 0))

# Drawn last so it includes events from this run
show_charts()
show_audit_history()
