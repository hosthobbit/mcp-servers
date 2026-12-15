# Contributing / how to add a server

Every server is one file in `servers/` plus one test file in `tests/`. Plain Python 3.10+ standard library only.

## Rules
1. **No dependencies, no API keys, no accounts.** Network use only to a named public no-key API, through `servers/_http.py` (polite, size-capped, blocks private addresses).
2. **Safe by default.** Read-only. File access only through `servers/_sandbox.py` (confined to `MCP_ROOT`, default the current folder). Never run shell commands built from user input. Never write outside a temp folder. Never log or return secrets: redact them.
3. **Use `mcpkit`.** Register tools with `@s.tool(name, description, properties, required)`; raise `ValueError` for bad input (it becomes a tool error). Keep the first line of the module docstring as a one-line description of the server. Keep `if __name__ == "__main__": s.run()`.
4. **Bounded output.** Cap lists (default 50 items), truncate long strings, never return a whole large file.
5. **Facts need a source.** Any legal, tax, price or rate value lives in a named constant with a comment giving the source URL and the date checked, and results say "check the official source".
6. **Offline tests.** `tests/test_<server>.py` must pass without network: test pure functions directly and run at least one end-to-end protocol check with `tests/helpers.py`. Live API checks are allowed only behind `LIVE=1`.
7. **Honest limits.** Say in the docstring or tool descriptions what the tool can't do.

Then run `python3 scripts/gen_readme.py` to refresh the README table, and `python3 -m unittest discover -s tests`.

## Template
```python
#!/usr/bin/env python3
"""One-line description of the server"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server

s = Server("my-server", "0.1.0")

@s.tool("shout", "Upper-case some text", {"text": {"type": "string"}}, ["text"])
def shout(text):
    return text.upper()

if __name__ == "__main__":
    s.run()
```
