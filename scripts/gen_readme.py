#!/usr/bin/env python3
"""Regenerate the server table in README.md and mcp.example.json by asking every server for its tools.

  python3 scripts/gen_readme.py
Servers are every servers/*.py that is not mcpkit.py and not a helper (name starting with '_' or listed in HELPERS).
Category = first line of the module docstring up to ' - ' is not used; the docstring's first line is the description.
"""
import ast, json, os, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRV = os.path.join(ROOT, "servers")
HELPERS = {"mcpkit.py", "evidence_gate.py"}
START, END = "<!-- SERVERS:START -->", "<!-- SERVERS:END -->"


def describe(path):
    src = open(path, encoding="utf-8").read()
    doc = (ast.get_docstring(ast.parse(src)) or "").strip().splitlines()
    d = (doc[0] if doc else "").rstrip(".")
    return d[len("MCP server: "):] if d.startswith("MCP server: ") else d


def tools_of(script):
    msgs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}]
    r = subprocess.run([sys.executable, os.path.join(SRV, script)], input="\n".join(map(json.dumps, msgs)) + "\n",
                       text=True, capture_output=True, timeout=30)
    out = {json.loads(l)["id"]: json.loads(l) for l in r.stdout.splitlines()}
    return [t["name"] for t in out[2]["result"]["tools"]]


def main():
    files = sorted(f for f in os.listdir(SRV) if f.endswith(".py") and f not in HELPERS and not f.startswith("_"))
    rows, cfg = [], {}
    for f in files:
        name = f[:-3].replace("_", "-")
        tl = tools_of(f)
        rows.append(f"| [`{name}`](servers/{f}) | {describe(os.path.join(SRV, f))} | {', '.join('`'+t+'`' for t in tl)} |")
        cfg[name] = {"command": "python3", "args": [f"/path/to/mcp-servers/servers/{f}"]}
    table = f"{START}\n**{len(files)} servers**\n\n| Server | What it does | Tools |\n|---|---|---|\n" + "\n".join(rows) + f"\n{END}"
    p = os.path.join(ROOT, "README.md")
    s = open(p, encoding="utf-8").read()
    if START in s:
        a, b = s.index(START), s.index(END) + len(END)
        s = s[:a] + table + s[b:]
    else:
        raise SystemExit("README.md has no SERVERS markers")
    open(p, "w", encoding="utf-8").write(s)
    json.dump({"mcpServers": cfg}, open(os.path.join(ROOT, "mcp.example.json"), "w"), indent=2)
    print(f"{len(files)} servers documented")


if __name__ == "__main__":
    main()
