#!/usr/bin/env python3
"""Evidence gate: block "VERIFIED" claims that carry no evidence.

A log line that says VERIFIED must also contain evidence: a URL, a file path,
a `command` in backticks, or an "Evidence:" label followed by something that
is not a placeholder. Otherwise the line is flagged and can be downgraded to
"DONE, NOT VERIFIED".

CLI:   evidence_gate.py check FILE [--fix]
Hook:  evidence_gate.py hook   (Claude Code PostToolUse; reads JSON on stdin)
"""
import json, re, sys, fnmatch, os

CLAIM = re.compile(r"\bVERIFIED\b")
NEGATED = re.compile(r"\b(NOT|UN)[ -]?VERIFIED\b|\bUNVERIFIED\b", re.I)
URL = re.compile(r"https?://\S+")
PATH = re.compile(r"(?:~|\.{0,2})/[\w.\-]+(?:/[\w.\-]+)+|\b[\w\-]+\.(?:md|py|js|ts|json|txt|log|png|html|sh)\b")
CMD = re.compile(r"`[^`\n]{3,}`")
LABEL = re.compile(r"\bEvidence:\s*(\S.*)", re.I)
PLACEHOLDER = re.compile(r"^(?:n/?a|none|tbd|todo|\.\.\.|-|\?|see above|trust me)\W*$", re.I)


def has_evidence(line: str) -> bool:
    if URL.search(line) or PATH.search(line) or CMD.search(line):
        return True
    m = LABEL.search(line)
    return bool(m and not PLACEHOLDER.match(m.group(1).strip()))


def is_claim(line: str) -> bool:
    return bool(CLAIM.search(NEGATED.sub("", line)))


def check_text(text: str):
    """Return list of (line_number, line) that claim VERIFIED without evidence."""
    bad = []
    for n, line in enumerate(text.splitlines(), 1):
        if is_claim(line) and not has_evidence(line):
            bad.append((n, line))
    return bad


def fix_text(text: str) -> str:
    out = []
    for line in text.splitlines():
        if is_claim(line) and not has_evidence(line):
            line = re.sub(r"\bVERIFIED\b", "DONE, NOT VERIFIED", NEGATED.sub(lambda m: m.group(0), line), count=1)
        out.append(line)
    return "\n".join(out) + ("\n" if text.endswith("\n") else "")


def cmd_check(path, fix=False):
    text = open(path, encoding="utf-8").read()
    bad = check_text(text)
    for n, line in bad:
        print(f"{path}:{n}: VERIFIED without evidence: {line.strip()[:120]}")
    if bad and fix:
        open(path, "w", encoding="utf-8").write(fix_text(text))
        print(f"downgraded {len(bad)} line(s) to DONE, NOT VERIFIED")
        return 0
    return 1 if bad else 0


def cmd_hook():
    """PostToolUse hook. Exit 2 sends stderr back to Claude."""
    try:
        data = json.load(sys.stdin)
    except Exception:
        return 0
    inp = data.get("tool_input") or {}
    path = inp.get("file_path") or ""
    patterns = os.environ.get("EVIDENCE_GATE_FILES", "*WORK-LOG*,*HANDOVER*,*handover*,*VERDICT*").split(",")
    if not path or not any(fnmatch.fnmatch(path, p.strip()) for p in patterns):
        return 0
    if not os.path.isfile(path):
        return 0
    bad = check_text(open(path, encoding="utf-8", errors="replace").read())
    if not bad:
        return 0
    lines = "\n".join(f"  line {n}: {l.strip()[:100]}" for n, l in bad[:10])
    print(
        "Evidence gate: these lines claim VERIFIED but give no evidence (URL, file path, `command` "
        f"or 'Evidence: ...').\n{lines}\nAdd the evidence, or change them to 'DONE, NOT VERIFIED'.",
        file=sys.stderr,
    )
    return 2


def main(argv):
    if len(argv) >= 2 and argv[1] == "hook":
        return cmd_hook()
    if len(argv) >= 3 and argv[1] == "check":
        return cmd_check(argv[2], "--fix" in argv[3:])
    print(__doc__)
    return 64


if __name__ == "__main__":
    sys.exit(main(sys.argv))
