"""Shared test helpers: talk JSON-RPC to a server process."""
import json, os, subprocess, sys

SRV = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "servers")


def rpc(script, calls, env=None, timeout=30):
    """Send initialize + calls to servers/<script>; return {id: response}. Ids start at 2."""
    msgs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"}]
    msgs += [{"jsonrpc": "2.0", "id": i + 2, **c} for i, c in enumerate(calls)]
    r = subprocess.run([sys.executable, os.path.join(SRV, script)], input="\n".join(json.dumps(m) for m in msgs) + "\n",
                       text=True, capture_output=True, env={**os.environ, **(env or {})}, timeout=timeout)
    assert r.returncode == 0, r.stderr
    return {o["id"]: o for o in map(json.loads, r.stdout.splitlines())}


def call(name, args=None):
    return {"method": "tools/call", "params": {"name": name, "arguments": args or {}}}


def text(resp):
    return resp["result"]["content"][0]["text"]


def data(resp):
    return json.loads(text(resp))


def is_error(resp):
    return bool(resp["result"].get("isError"))
