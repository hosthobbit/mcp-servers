#!/usr/bin/env python3
"""MCP server: catch VERIFIED claims that carry no evidence."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import evidence_gate as g

s = Server("evidence-check", "0.1.0")


@s.tool("check_claims", "List lines that say VERIFIED without evidence (URL, file path, `command` or a real 'Evidence:' note).",
        {"text": {"type": "string"}}, ["text"])
def check_claims(text):
    bad = g.check_text(text)
    return {"ok": not bad, "problems": [{"line": n, "text": l.strip()[:200]} for n, l in bad]}


@s.tool("downgrade_unproven", "Return the text with unproven VERIFIED lines changed to 'DONE, NOT VERIFIED'.",
        {"text": {"type": "string"}}, ["text"])
def downgrade_unproven(text):
    return g.fix_text(text)


if __name__ == "__main__":
    s.run()
