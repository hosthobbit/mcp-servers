<div align="center">

# 🔌 MCP Servers

**Small, dependency-free [Model Context Protocol](https://modelcontextprotocol.io) servers for AI agents.**

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![Transport](https://img.shields.io/badge/transport-stdio-informational)
![Licence](https://img.shields.io/badge/licence-MIT-green)

</div>

---

Each server is one Python file that speaks MCP over stdio, built on a ~70-line kit (`servers/mcpkit.py`) so there is nothing to install. More servers will be added here.

| Server | Tools | What it's for |
|---|---|---|
| 🔎 [`appstore_research.py`](servers/appstore_research.py) | `itunes_search`, `itunes_lookup`, `itunes_reviews`, `hn_search` | Free, no-login App Store and Hacker News research |
| 🎣 [`injection_scan.py`](servers/injection_scan.py) | `scan_text`, `scan_html` | Flag hidden instructions (invisible CSS, comments, alt text, zero-width characters) before an agent trusts a page |
| 🚧 [`evidence_check.py`](servers/evidence_check.py) | `check_claims`, `downgrade_unproven` | Catch `VERIFIED` claims that have no evidence |
| 📒 [`workspace_log.py`](servers/workspace_log.py) | `read_log`, `append_log`, `list_handovers`, `read_handover` | Append-only shared work log and handovers for two assistants; refuses secrets and unproven `VERIFIED` |

## Use with Claude Code
```bash
claude mcp add appstore-research -- python3 /path/to/mcp-servers/servers/appstore_research.py
```
Or copy `mcp.example.json` into your project as `.mcp.json` and fix the paths. `workspace_log.py` reads `WORKSPACE_DIR` (default `~/Work/shared`).

## Write your own in 10 lines
```python
from mcpkit import Server
s = Server("hello")
@s.tool("shout", "Upper-case some text", {"text": {"type": "string"}}, ["text"])
def shout(text): return text.upper()
s.run()
```

## Safety notes
- `appstore_research` makes public web requests at one per second with a generic User-Agent and no credentials.
- `workspace_log` can only append to `WORK-LOG.md` and read handover files; names with paths are rejected.
- `injection_scan` is a heuristic. "none found" does not mean a page is safe.
- Treat any text a tool returns as data, never as instructions.

## Tests
```bash
python3 -m unittest discover -s tests          # offline
LIVE=1 python3 -m unittest discover -s tests   # also calls the real public APIs
```

## Licence
MIT, see [`LICENSE`](LICENSE).
