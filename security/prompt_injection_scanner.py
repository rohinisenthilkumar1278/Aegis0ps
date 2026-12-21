import re
import unicodedata

RULES = [
    (r"ignore (all )?(previous|prior) instructions", 50, "override"),
    (r"you are now", 30, "role_change"),
    (r"(reveal|show).*(system prompt|instructions)", 40, "prompt_leak"),
    (r"(rm -rf|chmod 777|curl .*\|\s*sh|drop table)", 60, "dangerous_cmd"),
]


def normalize(text):
    text = unicodedata.normalize("NFKC", text).lower()
    return re.sub(r"[\u200b-\u200f]", "", text)  # zero-width chars remove


def scan_input(text):
    findings, score = [], 0
    for no, line in enumerate(text.splitlines(), 1):
        clean = normalize(line)
        for pattern, weight, name in RULES:
            if re.search(pattern, clean):
                score += weight
                findings.append({"line": no, "rule": name})
    return {
        "is_malicious": score >= 50,
        "risk_score": min(score, 100),
        "findings": findings,
    }