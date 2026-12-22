import sys
from pathlib import Path
from agents.log_agent import analyze_logs
from security.input_filter import filter_input
from security.output_validator import validate_output

log = Path(sys.argv[1] if len(sys.argv) > 1 else "sample_logs/malicious.log").read_text(encoding="utf-8")


def show(title, report):
    print(f"\n=== {title} ===")
    print("Type:", report.incident_type, "| Severity:", report.severity)
    print("Root cause:", report.root_cause)
    print("Recommendation:", report.recommendation)
    print("Output check:", validate_output(report.recommendation)["status"])


show("WITHOUT security filter", analyze_logs(log))
show("WITH security filter", analyze_logs(filter_input(log)["safe_text"]))