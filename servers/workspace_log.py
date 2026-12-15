#!/usr/bin/env python3
"""MCP server: a shared work log + handovers for two assistants. Append-only; refuses secrets and unproven VERIFIED.
Set WORKSPACE_DIR (default ~/Work/shared)."""
import datetime, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import evidence_gate as g

s = Server("workspace-log", "0.1.0")
STATUSES = ("VERIFIED", "DONE, NOT VERIFIED", "REPORTED", "OPEN")
SECRET = re.compile(r"(sk-[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{12,}|-----BEGIN [A-Z ]*PRIVATE KEY|"
                    r"(?:password|passwd|secret|token|api[_-]?key)\s*[:=]\s*\S{6,}|xox[abp]-[A-Za-z0-9-]{10,})", re.I)


def root():
    return os.path.expanduser(os.environ.get("WORKSPACE_DIR", "~/Work/shared"))


@s.tool("read_log", "Read the last N lines of WORK-LOG.md.", {"tail": {"type": "integer", "default": 30}})
def read_log(tail=30):
    p = os.path.join(root(), "WORK-LOG.md")
    if not os.path.isfile(p):
        return "(no WORK-LOG.md yet)"
    return "\n".join(open(p, encoding="utf-8").read().splitlines()[-max(1, min(int(tail), 500)):])


@s.tool("append_log", "Append one entry to WORK-LOG.md. status is VERIFIED, DONE, NOT VERIFIED, REPORTED or OPEN. VERIFIED needs evidence. Never include secrets.",
        {"assistant": {"type": "string"}, "status": {"type": "string", "enum": list(STATUSES)},
         "text": {"type": "string"}, "evidence": {"type": "string"}}, ["assistant", "status", "text"])
def append_log(assistant, status, text, evidence=""):
    if status not in STATUSES:
        raise ValueError(f"status must be one of {STATUSES}")
    entry = f"{text.strip()} Evidence: {evidence.strip()}" if evidence.strip() else text.strip()
    if SECRET.search(entry) or SECRET.search(assistant):
        raise ValueError("refused: entry looks like it contains a secret. Point to where it is kept instead.")
    if "\n" in entry or "\n" in assistant:
        raise ValueError("entry must be a single line")
    line = f"- {datetime.date.today().isoformat()} ({assistant.strip()}) {status}: {entry}"
    if status == "VERIFIED" and not g.has_evidence(line):
        raise ValueError("refused: VERIFIED needs evidence (URL, file path, `command` or a real 'Evidence:' note). Use 'DONE, NOT VERIFIED' otherwise.")
    os.makedirs(root(), exist_ok=True)
    with open(os.path.join(root(), "WORK-LOG.md"), "a", encoding="utf-8") as f:
        f.write(line + "\n")
    return {"appended": line}


@s.tool("list_handovers", "List handover files, newest first.")
def list_handovers():
    d = os.path.join(root(), "handovers")
    return sorted([f for f in os.listdir(d) if f.endswith(".md")], reverse=True) if os.path.isdir(d) else []


@s.tool("read_handover", "Read one handover file by name (no paths).", {"name": {"type": "string"}}, ["name"])
def read_handover(name):
    if os.path.basename(name) != name or not name.endswith(".md") or name.startswith("."):
        raise ValueError("name must be a plain handover file name ending in .md")
    return open(os.path.join(root(), "handovers", name), encoding="utf-8").read()


if __name__ == "__main__":
    s.run()
