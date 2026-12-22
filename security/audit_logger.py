import json
from datetime import datetime, timezone
from pathlib import Path

AUDIT_FILE = Path("logs/audit.jsonl")


def log_event(event, **details):
    AUDIT_FILE.parent.mkdir(parents=True, exist_ok=True)
    record = {"time": datetime.now(timezone.utc).isoformat(), "event": event, **details}
    with AUDIT_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")


def read_events():
    if not AUDIT_FILE.exists():
        return []
    return [json.loads(line) for line in AUDIT_FILE.read_text(encoding="utf-8").splitlines()]