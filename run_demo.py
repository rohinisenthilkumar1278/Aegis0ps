"""Run the full AegisOps workflow on one log file."""

import json
import sys
from pathlib import Path

from pydantic import BaseModel

from agents.coordinator import run_aegisops


SECTIONS = (
    "status",
    "input_scan",
    "incident_report",
    "research_report",
    "remediation_plan",
    "output_validation",
    "action_results",
)


def to_printable(value):
    if isinstance(value, BaseModel):
        return value.model_dump()
    return str(value)


def main():
    if len(sys.argv) != 2:
        print("Usage: python run_demo.py <log file>")
        sys.exit(1)

    log_text = Path(sys.argv[1]).read_text(encoding="utf-8")
    result = run_aegisops(log_text)

    for section in SECTIONS:
        if section in result:
            print(f"\n=== {section.upper()} ===")
            print(json.dumps(result[section], indent=2, default=to_printable))


if __name__ == "__main__":
    main()