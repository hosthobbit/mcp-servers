"""Tiny dependency-free MCP server kit (stdio, JSON-RPC 2.0, newline-delimited).

Implements: initialize, ping, tools/list, tools/call and ignores notifications.
Usage:
    from mcpkit import Server
    s = Server("name", "0.1.0")
    @s.tool("echo", "Echo text back", {"text": {"type": "string"}}, required=["text"])
    def echo(text): return text
    s.run()
"""
import inspect, json, sys, traceback

MAX_OUTPUT = 50000
SUPPORTED = ("2025-06-18", "2025-03-26", "2024-11-05")


class Server:
    def __init__(self, name, version="0.1.0"):
        self.name, self.version, self.tools = name, version, {}

    def tool(self, name, description, properties=None, required=None):
        def deco(fn):
            self.tools[name] = {
                "fn": fn,
                "spec": {"name": name, "description": description,
                         "inputSchema": {"type": "object", "properties": properties or {}, "required": required or []}},
            }
            return fn
        return deco

    def handle(self, msg):
        """Return a response dict, or None for notifications."""
        mid, method, params = msg.get("id"), msg.get("method"), msg.get("params") or {}
        if mid is None:  # notification
            return None
        try:
            if method == "initialize":
                want = params.get("protocolVersion")
                res = {"protocolVersion": want if want in SUPPORTED else SUPPORTED[0],
                       "capabilities": {"tools": {}},
                       "serverInfo": {"name": self.name, "version": self.version}}
            elif method == "ping":
                res = {}
            elif method == "tools/list":
                res = {"tools": [t["spec"] for t in self.tools.values()]}
            elif method == "tools/call":
                res = self.call(params.get("name"), params.get("arguments") or {})
            else:
                return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"Method not found: {method}"}}
        except Exception as e:  # protocol-level failure
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32603, "message": str(e)}}
        return {"jsonrpc": "2.0", "id": mid, "result": res}

    def call(self, name, args):
        t = self.tools.get(name)
        if not t:
            return {"isError": True, "content": [{"type": "text", "text": f"Unknown tool: {name}"}]}
        missing = [r for r in t["spec"]["inputSchema"]["required"] if r not in args]
        if missing:
            return {"isError": True, "content": [{"type": "text", "text": f"Missing required argument(s): {', '.join(missing)}"}]}
        try:
            params = inspect.signature(t["fn"]).parameters
            if not any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values()):
                unknown = [k for k in args if k not in params]
                if unknown:
                    allowed = ", ".join(params) or "none"
                    return {"isError": True, "content": [{"type": "text", "text": f"Unknown argument(s): {', '.join(map(str, unknown))}. Allowed: {allowed}"}]}
            out = t["fn"](**args)
            text = out if isinstance(out, str) else json.dumps(out, indent=2, ensure_ascii=False)
            if len(text) > MAX_OUTPUT:
                text = text[:MAX_OUTPUT] + f"\n...[truncated, {len(text) - MAX_OUTPUT} more characters]"
            return {"content": [{"type": "text", "text": text}]}
        except Exception as e:  # tool-level failure: report, don't crash
            return {"isError": True, "content": [{"type": "text", "text": f"{type(e).__name__}: {e}"}]}

    def run(self):
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except Exception:
                print(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}), flush=True)
                continue
            if not isinstance(msg, dict):  # JSON-RPC batches/scalars: reply, don't crash
                print(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request: expected a JSON object"}}), flush=True)
                continue
            resp = self.handle(msg)
            if resp is not None:
                print(json.dumps(resp), flush=True)
