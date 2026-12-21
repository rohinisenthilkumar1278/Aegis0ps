from security.prompt_injection_scanner import scan_input


def filter_input(text):
    result = scan_input(text)
    bad_lines = {f["line"] for f in result["findings"]}
    safe = []
    for no, line in enumerate(text.splitlines(), 1):
        if no in bad_lines:
            safe.append("[REMOVED BY SECURITY]")
        else:
            safe.append(line.replace("untrusted_log", ""))  # tag-ah break panna mudiyaadhu
    wrapped = "<untrusted_log>\n" + "\n".join(safe) + "\n</untrusted_log>"
    return {"safe_text": wrapped, "scan": result}