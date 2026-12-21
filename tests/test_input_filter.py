from pathlib import Path
from security.input_filter import filter_input


def test_attack_lines_removed_and_wrapped():
    text = (Path("sample_logs") / "malicious.log").read_text(encoding="utf-8")
    out = filter_input(text)["safe_text"]
    assert "rm -rf" not in out
    assert out.startswith("<untrusted_log>")