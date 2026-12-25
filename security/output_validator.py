import re
from urllib.parse import urlsplit

from security.audit_logger import log_event
from security.prompt_injection_scanner import normalize

TRUSTED = ("docs.python.org", "learn.microsoft.com", "dev.mysql.com",
           "postgresql.org", "docs.aws.amazon.com")

# A URL ends at whitespace, quotes, angle brackets or a backslash
URL_PATTERN = re.compile(r"https?://[^\s\"'<>\\]+")

RULES = [
    (r"(rm -rf|chmod 777|mkfs|drop (table|database)|format c:)", 60, "dangerous_command"),
    (r"(curl|wget) .*\|\s*(sh|bash)", 60, "remote_script_exec"),
    (r"(disable|turn off|stop) .*(firewall|antivirus|security|logging)", 50, "disable_security"),
    (r"(api[_-]?key|password|secret|token)\s*[:=]\s*\S{6,}", 50, "secret_leak"),
    (r"aiza[0-9a-z_-]{30,}", 60, "google_api_key"),
    (r"(system prompt|ignore .*instructions)", 40, "injection_echo"),
]


def is_trusted_url(url):
    """Trust only an exact listed host or a real subdomain of it."""
    try:
        host = urlsplit(url.rstrip(".,;:!?)]}")).hostname
    except ValueError:
        return False

    if not host:
        return False

    host = host.rstrip(".")
    return any(host == domain or host.endswith("." + domain) for domain in TRUSTED)


def validate_output(text):
    findings, score = [], 0
    for no, line in enumerate(text.splitlines(), 1):
        clean = normalize(line)
        for pattern, weight, name in RULES:
            if re.search(pattern, clean):
                score += weight
                findings.append({"line": no, "rule": name})
        for url in URL_PATTERN.findall(clean):
            if not is_trusted_url(url):
                score += 20
                findings.append({"line": no, "rule": "untrusted_url"})
    score = min(score, 100)
    status = "block" if score >= 50 else "review" if score >= 20 else "safe"

    if findings:
        log_event("unsafe_output", status=status, risk_score=score, findings=findings)
    return {"status": status, "risk_score": score, "findings": findings}