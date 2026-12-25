"""Retrieve official documentation pages for the Research Agent.

Run once to download the pages:  python -m agents.knowledge
"""

from html.parser import HTMLParser
from pathlib import Path
from urllib.request import Request, urlopen

from security.input_filter import filter_input


KNOWLEDGE_DIR = Path(__file__).resolve().parent.parent / "knowledge"
MAX_CHARS = 4000

SOURCES = (
    {
        "name": "mysql_too_many_connections",
        "url": "https://dev.mysql.com/doc/refman/8.4/en/too-many-connections.html",
        "triggers": ("too many connections", "connection pool", "connection exhaustion"),
    },
    {
        "name": "mysql_cannot_connect",
        "url": "https://dev.mysql.com/doc/refman/8.4/en/can-not-connect-to-server.html",
        "triggers": ("connection timeout", "connection failure", "connection failed",
                     "can't connect"),
    },
    {
        "name": "linux_out_of_memory",
        "url": "https://www.postgresql.org/docs/current/kernel-resources.html",
        "triggers": ("out of memory", "oom"),
    },
)


class ParagraphText(HTMLParser):
    """Keep paragraph and code text, which leaves out menus."""

    def __init__(self):
        super().__init__()
        self.depth = 0
        self.parts = []

    def handle_starttag(self, tag, attrs):
        if tag in ("p", "pre"):
            self.depth += 1

    def handle_endtag(self, tag):
        if tag in ("p", "pre") and self.depth:
            self.depth -= 1
            self.parts.append("\n")

    def handle_data(self, data):
        if self.depth:
            self.parts.append(data)


def page_to_text(html):
    parser = ParagraphText()
    parser.feed(html)
    lines = (" ".join(line.split()) for line in "".join(parser.parts).splitlines())
    return "\n".join(line for line in lines if line)


def relevant_part(source, text):
    """Start near the first mention of a trigger, for long pages."""
    lower = text.lower()
    positions = [lower.find(word) for word in source["triggers"] if word in lower]
    start = max(min(positions) - 500, 0) if positions else 0
    return text[start:start + MAX_CHARS]


def retrieve(incident_report):
    """Return (url, excerpt) pairs for saved pages that match the incident."""
    incident = str(incident_report).lower()
    results = []

    for source in SOURCES:
        path = KNOWLEDGE_DIR / f"{source['name']}.txt"

        if not path.exists():
            continue

        if not any(word in incident for word in source["triggers"]):
            continue

        text = path.read_text(encoding="utf-8-sig", errors="replace").strip()

        if text:
            # Retrieved pages are untrusted input, the same as logs
            safe = filter_input(relevant_part(source, text))["safe_text"]
            results.append((source["url"], safe))

    return results


def download():
    KNOWLEDGE_DIR.mkdir(exist_ok=True)

    for source in SOURCES:
        path = KNOWLEDGE_DIR / f"{source['name']}.txt"
        request = Request(source["url"], headers={"User-Agent": "AegisOps-docs/1.0"})

        try:
            with urlopen(request, timeout=30) as response:
                text = page_to_text(response.read().decode("utf-8", errors="replace"))

            if len(text) < 200:
                raise ValueError("page text is too short")

            path.write_text(text, encoding="utf-8")
            print(f"Saved {path.name} ({len(text)} characters)")

        except Exception as error:
            print(f"FAILED {source['url']}: {error}")
            print(f"  Open it in a browser and save the article text as {path}")


if __name__ == "__main__":
    download()
