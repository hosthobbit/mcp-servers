#!/usr/bin/env python3
"""MCP server: validate, format, query, diff, flatten and infer schemas for JSON (inline text or sandboxed file).

Limits: standard JSON only (Python's parser also accepts NaN/Infinity); queries use a small dotted-path
language (a.b[0], [*], ["odd key"]), not full JSONPath; infer_schema is a heuristic JSON-Schema sketch from
samples, not a guarantee; very deeply nested input is rejected; output is capped."""
import json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _sandbox

s = Server("json-tools", "0.1.0")
MAX_ITEMS = 50
MAX_DIFFS = 200
MAX_TEXT = 2 * 1024 * 1024
WILD = object()
TOKEN = re.compile(r'\[\s*("(?:[^"\\]|\\.)*"|-?\d+|\*)\s*\]')
PLAIN_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_\-]*$")

TEXT = {"type": "string", "description": "Inline JSON text"}
PATH = {"type": "string", "description": "Or a file path inside the allowed folder (MCP_ROOT)"}


def _src(text, path, label="input"):
    if text is not None and path:
        raise ValueError(f"give {label} as text or path, not both")
    if path:
        return _sandbox.read_text(path)
    if text is None:
        raise ValueError(f"{label}: provide text or path")
    if len(text) > MAX_TEXT:
        raise ValueError(f"{label} too large (limit {MAX_TEXT} characters)")
    return text


def _dupes_hook(pairs):
    seen, dup = set(), []
    for k, _ in pairs:
        if k in seen:
            dup.append(k)
        seen.add(k)
    if dup:
        _DUPES.extend(dup)
    return dict(pairs)


_DUPES = []


def _parse(text, label="input"):
    try:
        return json.loads(text)
    except json.JSONDecodeError as e:
        raise ValueError(f"{label}: invalid JSON at line {e.lineno}, column {e.colno}: {e.msg}")
    except RecursionError:
        raise ValueError(f"{label}: nested too deeply")


def _load(text, path, label="input"):
    return _parse(_src(text, path, label), label)


def _quote_key(k):
    return k if PLAIN_KEY.match(k) else "[" + json.dumps(k, ensure_ascii=False) + "]"


def fmt_path(tokens):
    out = "$"
    for t in tokens:
        if isinstance(t, int):
            out += f"[{t}]"
        elif t is WILD:
            out += "[*]"
        else:
            q = _quote_key(t)
            out += q if q.startswith("[") else "." + q
    return out


def parse_path(p):
    p = p.strip()
    if p.startswith("$"):
        p = p[1:]
    toks, i = [], 0
    while i < len(p):
        c = p[i]
        if c == ".":
            i += 1
            continue
        if c == "[":
            m = TOKEN.match(p, i)
            if not m:
                raise ValueError(f"bad bracket expression at position {i} in path {p!r}")
            g = m.group(1)
            toks.append(WILD if g == "*" else (json.loads(g) if g.startswith('"') else int(g)))
            i = m.end()
            continue
        j = i
        while j < len(p) and p[j] not in ".[":
            j += 1
        toks.append(p[i:j])
        i = j
    return toks


def run_query(doc, toks):
    cur = [([], doc)]
    for t in toks:
        nxt = []
        for pth, v in cur:
            if t is WILD:
                if isinstance(v, list):
                    nxt += [(pth + [i], x) for i, x in enumerate(v)]
                elif isinstance(v, dict):
                    nxt += [(pth + [k], x) for k, x in v.items()]
            elif isinstance(t, int) and isinstance(v, list):
                if -len(v) <= t < len(v):
                    nxt.append((pth + [t % len(v)], v[t]))
            elif isinstance(t, str) and isinstance(v, dict) and t in v:
                nxt.append((pth + [t], v[t]))
        cur = nxt
    return cur


def _type_name(v):
    return ("null" if v is None else "boolean" if isinstance(v, bool) else "integer" if isinstance(v, int)
            else "number" if isinstance(v, float) else "string" if isinstance(v, str)
            else "array" if isinstance(v, list) else "object")


def diff_docs(a, b, path=None, out=None):
    path, out = path or [], out if out is not None else []
    if len(out) > MAX_DIFFS * 5:
        return out
    if isinstance(a, dict) and isinstance(b, dict):
        for k in a:
            if k not in b:
                out.append({"op": "removed", "path": fmt_path(path + [k]), "value": a[k]})
            else:
                diff_docs(a[k], b[k], path + [k], out)
        for k in b:
            if k not in a:
                out.append({"op": "added", "path": fmt_path(path + [k]), "value": b[k]})
    elif isinstance(a, list) and isinstance(b, list):
        for i in range(min(len(a), len(b))):
            diff_docs(a[i], b[i], path + [i], out)
        for i in range(len(b), len(a)):
            out.append({"op": "removed", "path": fmt_path(path + [i]), "value": a[i]})
        for i in range(len(a), len(b)):
            out.append({"op": "added", "path": fmt_path(path + [i]), "value": b[i]})
    elif a != b or _type_name(a) != _type_name(b):
        out.append({"op": "changed", "path": fmt_path(path), "from": a, "to": b})
    return out


STR_FORMATS = [("date-time", re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d(:\d\d(\.\d+)?)?(Z|[+-]\d\d:?\d\d)?$")),
               ("date", re.compile(r"^\d{4}-\d\d-\d\d$")),
               ("uuid", re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")),
               ("email", re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")),
               ("uri", re.compile(r"^https?://\S+$"))]


def infer(v, depth=0):
    if depth > 40:
        return {}
    t = _type_name(v)
    if t == "string":
        for name, rx in STR_FORMATS:
            if rx.match(v):
                return {"type": "string", "format": name}
        return {"type": "string"}
    if t == "array":
        sch = {"type": "array"}
        items = None
        for x in v[:1000]:
            i = infer(x, depth + 1)
            items = i if items is None else merge(items, i)
        if items is not None:
            sch["items"] = items
        return sch
    if t == "object":
        return {"type": "object", "properties": {k: infer(x, depth + 1) for k, x in v.items()}, "required": sorted(v)}
    return {"type": t}


def _types(sch):
    t = sch.get("type", [])
    return set(t if isinstance(t, list) else [t]) if t else set()


def merge(a, b):
    if not a or not b:
        return {}
    ta, tb = _types(a), _types(b)
    types = ta | tb
    if "integer" in types and "number" in types:
        types.discard("integer")
    out = {"type": sorted(types) if len(types) > 1 else next(iter(types), None)}
    if out["type"] is None:
        del out["type"]
    if "object" in types:
        oa = a if "object" in ta else None
        ob = b if "object" in tb else None
        if oa and ob:
            props = {}
            for k in set(oa.get("properties", {})) | set(ob.get("properties", {})):
                pa, pb = oa.get("properties", {}).get(k), ob.get("properties", {}).get(k)
                props[k] = merge(pa, pb) if pa is not None and pb is not None else (pa if pb is None else pb)
            out["properties"] = dict(sorted(props.items()))
            out["required"] = sorted(set(oa.get("required", [])) & set(ob.get("required", [])))
        else:
            src = oa or ob
            out["properties"] = src.get("properties", {})
            out["required"] = []
    if "array" in types:
        ia = a.get("items") if "array" in ta else None
        ib = b.get("items") if "array" in tb else None
        items = merge(ia, ib) if ia is not None and ib is not None else (ia if ia is not None else ib)
        if items is not None:
            out["items"] = items
    if "string" in types and a.get("format") and a.get("format") == b.get("format"):
        out["format"] = a["format"]
    return out


def flatten(v, path=None, out=None):
    path, out = path or [], out if out is not None else {}
    if isinstance(v, dict) and v:
        for k, x in v.items():
            flatten(x, path + [k], out)
    elif isinstance(v, list) and v:
        for i, x in enumerate(v):
            flatten(x, path + [i], out)
    else:
        key = fmt_path(path)[1:].lstrip(".") if path else "$"
        out[key] = v
    return out


def unflatten(flat):
    root = [None]  # holder so the root may be replaced
    for key, val in flat.items():
        toks = [] if key == "$" else parse_path(key)
        if any(t is WILD for t in toks):
            raise ValueError(f"wildcard not allowed in key {key!r}")
        holder, slot = root, 0
        for t in toks:
            cur = holder[slot]
            if cur is None:
                cur = holder[slot] = [] if isinstance(t, int) else {}
            if isinstance(t, int):
                if not isinstance(cur, list):
                    raise ValueError(f"conflict at {key!r}: index into a non-array")
                if t < 0 or t > 100000:
                    raise ValueError(f"index out of range in {key!r}")
                while len(cur) <= t:
                    cur.append(None)
                holder, slot = cur, t
            else:
                if not isinstance(cur, dict):
                    raise ValueError(f"conflict at {key!r}: key into a non-object")
                cur.setdefault(t, None)
                holder, slot = cur, t
        if holder[slot] is not None and toks:
            raise ValueError(f"conflict at {key!r}: path already has a value")
        holder[slot] = val
    return root[0]


def sort_keys(v):
    if isinstance(v, dict):
        return {k: sort_keys(v[k]) for k in sorted(v)}
    if isinstance(v, list):
        return [sort_keys(x) for x in v]
    return v


@s.tool("validate", "Check JSON is valid. On failure returns line, column and message; also reports duplicate keys (last one wins) and top-level type.",
        {"text": TEXT, "path": PATH})
def validate(text=None, path=None):
    raw = _src(text, path)
    _DUPES.clear()
    try:
        doc = json.loads(raw, object_pairs_hook=_dupes_hook)
    except json.JSONDecodeError as e:
        ctx = raw.splitlines()[e.lineno - 1][:200] if raw.splitlines() and e.lineno <= len(raw.splitlines()) else ""
        return {"valid": False, "line": e.lineno, "column": e.colno, "position": e.pos, "error": e.msg, "line_text": ctx}
    except RecursionError:
        return {"valid": False, "error": "nested too deeply"}
    r = {"valid": True, "type": _type_name(doc), "characters": len(raw)}
    if isinstance(doc, (dict, list)):
        r["items"] = len(doc)
    if _DUPES:
        r["duplicate_keys"] = sorted(set(_DUPES))[:MAX_ITEMS]
    return r


@s.tool("format", "Pretty-print JSON with a chosen indent (0-8), optionally sorting keys.",
        {"text": TEXT, "path": PATH, "indent": {"type": "integer", "default": 2}, "sort_keys": {"type": "boolean"}})
def format_json(text=None, path=None, indent=2, sort_keys=False):
    if not 0 <= int(indent) <= 8:
        raise ValueError("indent must be 0-8")
    return json.dumps(_load(text, path), indent=int(indent) or None, sort_keys=bool(sort_keys), ensure_ascii=False)


@s.tool("minify", "Remove all insignificant whitespace from JSON.", {"text": TEXT, "path": PATH})
def minify(text=None, path=None):
    return json.dumps(_load(text, path), separators=(",", ":"), ensure_ascii=False)


@s.tool("query", "Extract values with a dotted path: a.b[0].c, negative indexes [-1], [*] for all items/values, [\"odd.key\"] for awkward keys. Returns matches with their exact paths.",
        {"text": TEXT, "path": PATH, "query": {"type": "string", "description": "e.g. users[*].email"}}, ["query"])
def query(query, text=None, path=None):
    doc = _load(text, path)
    res = run_query(doc, parse_path(query))
    return {"query": query, "count": len(res), "truncated": len(res) > MAX_ITEMS,
            "matches": [{"path": fmt_path(p), "value": v} for p, v in res[:MAX_ITEMS]]}


@s.tool("diff", "Structural diff of two JSON documents: added, removed and changed paths (arrays compared by index, not by identity).",
        {"a": TEXT, "b": TEXT, "a_path": PATH, "b_path": PATH})
def diff(a=None, b=None, a_path=None, b_path=None):
    da, db = _load(a, a_path, "a"), _load(b, b_path, "b")
    d = diff_docs(da, db)
    return {"identical": not d, "count": len(d), "truncated": len(d) > MAX_DIFFS, "differences": d[:MAX_DIFFS]}


@s.tool("infer_schema", "Infer a JSON-Schema-style sketch (types, required keys, string formats) from a sample document. Heuristic: sample-based only.",
        {"text": TEXT, "path": PATH})
def infer_schema(text=None, path=None):
    sch = infer(_load(text, path))
    sch["$schema"] = "https://json-schema.org/draft/2020-12/schema"
    return sch


@s.tool("flatten", "Flatten nested JSON to a single-level object with keys like a.b[0].c. Empty {} and [] are kept as leaf values.",
        {"text": TEXT, "path": PATH})
def flatten_tool(text=None, path=None):
    f = flatten(_load(text, path))
    if len(f) > 5000:
        raise ValueError(f"too many leaves ({len(f)}); limit 5000")
    return f


@s.tool("unflatten", "Rebuild nested JSON from a flat object whose keys use the flatten notation (a.b[0].c). Errors on conflicting paths.",
        {"text": TEXT, "path": PATH})
def unflatten_tool(text=None, path=None):
    flat = _load(text, path)
    if not isinstance(flat, dict):
        raise ValueError("input must be a JSON object of flat keys")
    return unflatten(flat)


@s.tool("sort_keys", "Recursively sort object keys alphabetically (array order is kept) and pretty-print.",
        {"text": TEXT, "path": PATH})
def sort_keys_tool(text=None, path=None):
    return json.dumps(sort_keys(_load(text, path)), indent=2, ensure_ascii=False)


if __name__ == "__main__":
    s.run()
