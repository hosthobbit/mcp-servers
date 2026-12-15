#!/usr/bin/env python3
"""MCP server: read, validate and edit Markdown front matter (YAML subset between --- lines, or TOML between +++ lines)."""
import json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
from _sandbox import read_text

# IMPORTANT: this is NOT a full YAML parser. YAML subset supported: `key: value` scalars (plain, 'single',
# "double"; true/false/null/numbers), inline lists [a, b], inline maps {a: 1}, block lists (- item),
# one-level maps (indented key: value lines), | and > block scalars, # comments.
# NOT supported (clear error, never silently wrong): anchors/aliases, tags, multi-document, nested
# maps deeper than one level, lists of maps, complex keys. Dates are kept as strings.
# TOML front matter is parsed with Python's tomllib (full TOML). Editing (set_key) changes only the
# one top-level key and keeps every other line, comment and the body byte-for-byte; it never writes files.

s = Server("frontmatter-tools", "0.1.0")
MAX_CHARS = 2_000_000
KEY_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*$")
RESERVED = {"true", "false", "null", "~", "yes", "no", "on", "off", "y", "n"}
_PROP = {"text": {"type": "string", "description": "Markdown with front matter (give this or path)"},
         "path": {"type": "string", "description": "file inside the allowed folder (MCP_ROOT)"}}


def get_text(text, path):
    if (text is None) == (path is None):
        raise ValueError("give exactly one of 'text' or 'path'")
    if path is not None:
        return read_text(path)
    if not isinstance(text, str):
        raise ValueError("'text' must be a string")
    if len(text) > MAX_CHARS:
        raise ValueError(f"text too large (limit {MAX_CHARS} characters)")
    return text


def split_fm(text):
    """Return (fmt, fm_lines, start_idx, end_idx, nl) where lines[start_idx:end_idx] is the front matter body,
    or (None, ...) when absent. Line indexes are into text.splitlines(keepends=False)."""
    nl = "\r\n" if "\r\n" in text else "\n"
    lines = text.lstrip("\ufeff").split("\n")
    lines = [l.rstrip("\r") for l in lines]
    if not lines:
        return None, [], 0, 0, nl
    first = lines[0].rstrip()
    if first not in ("---", "+++"):
        return None, [], 0, 0, nl
    closers = ("---", "...") if first == "---" else ("+++",)
    for i in range(1, len(lines)):
        if lines[i].rstrip() in closers:
            return ("yaml" if first == "---" else "toml"), lines, 1, i, nl
    raise ValueError(f"front matter opens with {first} but is never closed")


# ---------- YAML subset ----------
def unsupported(n, why):
    return ValueError(f"line {n}: unsupported YAML ({why}); this tool reads only a simple subset, not full YAML")


def strip_comment(v):
    out, q = [], None
    for i, ch in enumerate(v):
        if q:
            if ch == q:
                q = None
        elif ch in "\"'":
            q = ch
        elif ch == "#" and (i == 0 or v[i - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out).rstrip()


def split_flow(inner, n):
    parts, cur, q, depth = [], [], None, 0
    for ch in inner:
        if q:
            cur.append(ch)
            if ch == q:
                q = None
        elif ch in "\"'":
            q = ch
            cur.append(ch)
        elif ch in "[{":
            depth += 1
            cur.append(ch)
        elif ch in "]}":
            depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if q:
        raise ValueError(f"line {n}: unterminated quote")
    if "".join(cur).strip() or parts:
        parts.append("".join(cur))
    return [p.strip() for p in parts if p.strip() != "" or False]


def scalar(v, n):
    v = v.strip()
    if v == "" or v in ("~", "null", "Null", "NULL"):
        return None
    if v[0] in "&*!":
        raise unsupported(n, "anchors, aliases or tags")
    if v[0] == '"':
        if len(v) < 2 or not v.endswith('"'):
            raise ValueError(f"line {n}: unterminated double-quoted string")
        try:
            return json.loads(v)
        except ValueError:
            return v[1:-1].replace('\\"', '"')
    if v[0] == "'":
        if len(v) < 2 or not v.endswith("'"):
            raise ValueError(f"line {n}: unterminated single-quoted string")
        return v[1:-1].replace("''", "'")
    if v[0] == "[":
        if not v.endswith("]"):
            raise ValueError(f"line {n}: inline list is not closed on one line")
        return [scalar(x, n) for x in split_flow(v[1:-1], n)]
    if v[0] == "{":
        if not v.endswith("}"):
            raise ValueError(f"line {n}: inline map is not closed on one line")
        d = {}
        for part in split_flow(v[1:-1], n):
            k, sep, val = part.partition(":")
            if not sep:
                raise ValueError(f"line {n}: bad inline map entry '{part}'")
            d[scalar(k, n)] = scalar(val, n)
        return d
    if v in ("true", "True", "TRUE"):
        return True
    if v in ("false", "False", "FALSE"):
        return False
    if re.fullmatch(r"[-+]?\d+", v):
        return int(v)
    if re.fullmatch(r"[-+]?(\d+\.\d*|\.\d+|\d+)([eE][-+]?\d+)?", v):
        return float(v)
    return v


def parse_yaml(lines, start, end):
    data, i = {}, start
    base = start + 1  # for line numbers (1-based file line = idx + 1)
    while i < end:
        raw = lines[i]
        n = i + 1
        if not raw.strip() or raw.lstrip().startswith("#"):
            i += 1
            continue
        if raw[0] in " \t":
            raise unsupported(n, "unexpected indentation")
        if raw.startswith("- "):
            raise unsupported(n, "front matter must be a map of key: value")
        m = re.match(r"^([^\s:'\"#\[{][^:]*?|\"[^\"]*\"|'[^']*')\s*:(?:\s+(.*)|$)", raw)
        if not m:
            raise unsupported(n, f"cannot read line '{raw[:40]}'")
        key = scalar(m.group(1), n)
        if not isinstance(key, str):
            key = str(key)
        rest = strip_comment(m.group(2) or "")
        i += 1
        if key in data:
            raise ValueError(f"line {n}: duplicate key '{key}'")
        if rest in ("|", ">", "|-", ">-", "|+", ">+"):
            block = []
            while i < end and (not lines[i].strip() or lines[i][0] in " \t"):
                block.append(lines[i])
                i += 1
            ind = min((len(b) - len(b.lstrip()) for b in block if b.strip()), default=0)
            body = [b[ind:] if b.strip() else "" for b in block]
            while body and not body[-1]:
                body.pop()
            if rest[0] == "|":
                val = "\n".join(body)
            else:
                val = re.sub(r"(?<!\n)\n(?!\n)", " ", "\n".join(body))
            data[key] = val + ("\n" if not rest.endswith("-") and body else "")
            continue
        if rest != "":
            if rest[0] in "&*!":
                raise unsupported(n, "anchors, aliases or tags")
            data[key] = scalar(rest, n)
            continue
        # empty value: block list, one-level map, or null
        j, kids = i, []
        while j < end and (not lines[j].strip() or lines[j].lstrip().startswith("#") or lines[j][0] in " \t" or lines[j].startswith("- ") or lines[j] == "-"):
            kids.append((j, lines[j]))
            j += 1
        kids = [(k, l) for k, l in kids if l.strip() and not l.lstrip().startswith("#")]
        i = j
        if not kids:
            data[key] = None
        elif all(l.lstrip().startswith("-") for _, l in kids):
            items = []
            for k, l in kids:
                t = l.lstrip()
                if not (t == "-" or t.startswith("- ")):
                    raise unsupported(k + 1, "list item")
                body = strip_comment(t[1:].strip())
                if re.match(r"^[^\s'\"\[{][^:]*:(\s|$)", body):
                    raise unsupported(k + 1, "list of maps")
                if body.startswith("-"):
                    raise unsupported(k + 1, "nested list")
                items.append(scalar(body, k + 1))
            data[key] = items
        else:
            sub = {}
            for k, l in kids:
                if l.lstrip().startswith("-"):
                    raise unsupported(k + 1, "mixed list and map")
                mm = re.match(r"^\s+([^\s:'\"#\[{][^:]*?|\"[^\"]*\"|'[^']*')\s*:(?:\s+(.*)|$)", l)
                if not mm:
                    raise unsupported(k + 1, f"cannot read line '{l.strip()[:40]}'")
                sv = strip_comment(mm.group(2) or "")
                if sv == "":
                    raise unsupported(k + 1, "maps nested more than one level")
                sk = scalar(mm.group(1), k + 1)
                sub[str(sk)] = scalar(sv, k + 1)
            data[key] = sub
    return data


def parse_fm(text):
    """-> (format or None, data dict, body_start_line (1-based) )"""
    fmt, lines, a, b, nl = split_fm(text)
    if fmt is None:
        return None, {}, 1
    if fmt == "yaml":
        return fmt, parse_yaml(lines, a, b), b + 2
    try:
        import tomllib
    except ImportError:
        raise ValueError("TOML front matter needs Python 3.11+ (tomllib)")
    try:
        return fmt, tomllib.loads("\n".join(lines[a:b])), b + 2
    except tomllib.TOMLDecodeError as e:
        raise ValueError(f"bad TOML front matter: {e}")


def jsonable(v):
    if isinstance(v, dict):
        return {str(k): jsonable(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [jsonable(x) for x in v]
    if isinstance(v, (str, int, float, bool)) or v is None:
        return v
    return v.isoformat() if hasattr(v, "isoformat") else str(v)


def type_name(v):
    return "null" if v is None else "boolean" if isinstance(v, bool) else "number" if isinstance(v, (int, float)) else \
        "list" if isinstance(v, list) else "map" if isinstance(v, dict) else "string"


def lookup(d, dotted):
    """Find key (also dotted a.b for one-level maps). Returns (found, value)."""
    if dotted in d:
        return True, d[dotted]
    cur = d
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return False, None
    return True, cur


# ---------- tools ----------
@s.tool("parse_frontmatter", "Parse front matter (YAML subset or TOML) to JSON. Reports the format and the line where the body starts. Not full YAML: see server description.",
        _PROP)
def parse_frontmatter(text=None, path=None):
    fmt, d, body = parse_fm(get_text(text, path))
    return {"format": fmt or "none", "data": jsonable(d), "body_starts_at_line": body,
            "note": "YAML is read with a limited subset parser, not full YAML" if fmt == "yaml" else ""}


@s.tool("list_keys", "List the top-level front matter keys with their value types.", _PROP)
def list_keys(text=None, path=None):
    fmt, d, _ = parse_fm(get_text(text, path))
    return {"format": fmt or "none", "keys": [{"key": k, "type": type_name(v)} for k, v in list(d.items())[:200]], "count": len(d)}


@s.tool("validate_required", "Check that required keys exist and are non-empty (dotted names like author.name work for maps). Reports missing keys and keys present but empty (null, '', [], {}).",
        {**_PROP, "keys": {"type": "array", "items": {"type": "string"}}}, ["keys"])
def validate_required(keys, text=None, path=None):
    if not isinstance(keys, list) or not keys or not all(isinstance(k, str) and k for k in keys):
        raise ValueError("keys must be a non-empty list of non-empty strings")
    fmt, d, _ = parse_fm(get_text(text, path))
    missing, empty = [], []
    for k in keys:
        ok, v = lookup(d, k)
        if not ok:
            missing.append(k)
        elif v is None or v == "" or v == [] or v == {}:
            empty.append(k)
    return {"ok": not missing and not empty and fmt is not None, "format": fmt or "none", "missing": missing, "empty": empty,
            "note": "" if fmt else "no front matter found"}


@s.tool("strip_frontmatter", "Return the text with the front matter block removed (unchanged if there is none).", _PROP)
def strip_frontmatter(text=None, path=None):
    src = get_text(text, path)
    fmt, lines, a, b, nl = split_fm(src)
    if fmt is None:
        return src
    rest = lines[b + 1:]
    return nl.join(rest)


# ---------- editing ----------
def yaml_scalar(v):
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return json.dumps(v)
    if not isinstance(v, str):
        raise ValueError("unsupported value type for YAML")
    needs = (v == "" or v.lower() in RESERVED or v != v.strip() or "\n" in v or v[0] in "[]{}&*!|>'\"%@`#-?:,"
             or ": " in v or " #" in v or v.endswith(":") or re.fullmatch(r"[-+]?(\d[\d_]*\.?\d*|\.\d+)([eE][-+]?\d+)?", v) is not None)
    return json.dumps(v, ensure_ascii=False) if needs else v


def yaml_value(v):
    if isinstance(v, list):
        if any(isinstance(x, (list, dict)) for x in v):
            raise ValueError("nested lists/maps inside lists are not supported")
        return "[" + ", ".join(yaml_scalar(x) for x in v) + "]"
    if isinstance(v, dict):
        if any(isinstance(x, (list, dict)) for x in v.values()):
            raise ValueError("maps deeper than one level are not supported")
        for k in v:
            if not KEY_RE.match(str(k)):
                raise ValueError(f"unsafe map key: {k!r}")
        return "{" + ", ".join(f"{k}: {yaml_scalar(x)}" for k, x in v.items()) + "}"
    return yaml_scalar(v)


def toml_value(v):
    if v is None:
        raise ValueError("TOML has no null value")
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return json.dumps(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list):
        return "[" + ", ".join(toml_value(x) for x in v) + "]"
    if isinstance(v, dict):
        for k in v:
            if not KEY_RE.match(str(k)) or "." in str(k):
                raise ValueError(f"unsafe map key: {k!r}")
        return "{ " + ", ".join(f"{k} = {toml_value(x)}" for k, x in v.items()) + " }"
    raise ValueError("unsupported value type")


@s.tool("set_key", "Set a top-level front matter key and return the NEW full text (nothing is written to disk). Keeps all other lines, comments and the body unchanged. "
        "Adds front matter (YAML) if there is none; replaces the whole existing value (including a block list or map) of that key. Value may be a string, number, boolean, null (YAML only), list or one-level map. "
        "TOML: simple top-level keys only (not inside [tables]).",
        {**_PROP, "key": {"type": "string"}, "value": {"description": "string, number, boolean, null, list or object"}}, ["key", "value"])
def set_key(key, value, text=None, path=None):
    if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]*", key):
        raise ValueError("key must be letters, digits, '_' or '-' (no dots or spaces)")
    src = get_text(text, path)
    fmt, lines, a, b, nl = split_fm(src)
    if fmt is None:
        new = [f"{key}: {yaml_value(value)}"]
        out = nl.join(["---"] + new + ["---", ""]) + (nl if src.strip() else "") + src
        _verify(out, key, value)
        return out
    fm = lines[a:b]
    if fmt == "yaml":
        parse_yaml(lines, a, b)  # refuse to edit something we cannot read
        line = f"{key}: {yaml_value(value)}"
        hit = next((i for i, l in enumerate(fm) if re.match(rf"^{re.escape(key)}\s*:(\s|$)", l)), None)
        if hit is not None:
            end = hit + 1
            while end < len(fm) and (not fm[end].strip() and any(x.strip() and x[0] in " \t-" for x in fm[end + 1:end + 2])
                                      or fm[end][:1] in (" ", "\t") or fm[end].startswith("- ") or fm[end] == "-"):
                end += 1
            while end > hit + 1 and not fm[end - 1].strip():
                end -= 1
            fm[hit:end] = [line]
        else:
            fm.append(line)
    else:
        line = f"{key} = {toml_value(value)}"
        first_table = next((i for i, l in enumerate(fm) if l.lstrip().startswith("[")), len(fm))
        hit = next((i for i, l in enumerate(fm[:first_table]) if re.match(rf"^{re.escape(key)}\s*=", l)), None)
        if hit is not None:
            if re.match(r"^[^=]*=\s*(\[[^\]]*$|\"\"\"|''')", fm[hit]):
                raise ValueError("existing value spans several lines; edit it by hand (multi-line TOML not supported by set_key)")
            fm[hit] = line
        else:
            at = first_table
            while at > 0 and not fm[at - 1].strip():
                at -= 1
            fm.insert(at, line)
    out = nl.join(lines[:a] + fm + lines[b:])
    _verify(out, key, value)
    return out


def _verify(out, key, value):
    _, d, _ = parse_fm(out)
    if jsonable(d.get(key)) != jsonable(value) and not (isinstance(value, float) and d.get(key) == value):
        raise ValueError("internal check failed: written value does not read back identically; refusing to return it")


if __name__ == "__main__":
    s.run()
