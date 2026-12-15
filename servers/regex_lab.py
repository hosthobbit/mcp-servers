#!/usr/bin/env python3
"""MCP server: test, preview, explain and escape regular expressions (Python `re` dialect) safely.

Every call that runs a pattern against text happens in a separate child process with a hard time limit
(default 2 s, max 10 s) and a memory cap, and is killed on timeout, so catastrophic backtracking returns an
error instead of hanging the server. Limits: pattern <= 2000 chars, text <= 100,000 chars, results capped;
this is Python's regex flavour (not PCRE/JavaScript, e.g. no \\p{..}); explain covers common syntax and
a few warnings, it is not a full parser or a proof that a pattern is safe."""
import json, os, re, subprocess, sys

FLAGS = {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL, "x": re.VERBOSE, "a": re.ASCII}
MAX_PATTERN = 2000
MAX_TEXT = 100000
MAX_MATCHES = 100


def _flags(f):
    v = 0
    for ch in (f or ""):
        if ch not in FLAGS:
            raise ValueError(f"unknown flag {ch!r}; use any of: i (ignore case), m (multiline), s (dotall), x (verbose), a (ascii)")
        v |= FLAGS[ch]
    return v


def _clip(t, n=200):
    return t if len(t) <= n else t[:n] + "..."


def _worker_run(req):
    """Runs inside the child process only."""
    pat = re.compile(req["pattern"], _flags(req.get("flags")))
    text, op = req["text"], req["op"]
    if op == "test":
        mode = req.get("mode", "findall")
        if mode == "findall":
            it = pat.finditer(text)
        elif mode in ("search", "match", "fullmatch"):
            m = getattr(pat, mode)(text)
            it = iter([m] if m else [])
        else:
            raise ValueError("mode must be findall, search, match or fullmatch")
        out, n = [], 0
        for m in it:
            n += 1
            if n > 10000:
                break
            if len(out) < MAX_MATCHES:
                out.append({"index": n - 1, "start": m.start(), "end": m.end(), "text": _clip(m.group(0)),
                            "groups": [None if g is None else _clip(g) for g in m.groups()],
                            "named": {k: (None if v is None else _clip(v)) for k, v in m.groupdict().items()},
                            "group_spans": [list(m.span(i)) if m.span(i) != (-1, -1) else None for i in range(1, (pat.groups or 0) + 1)]})
        return {"groups_in_pattern": pat.groups, "group_names": list(pat.groupindex), "total_matches": n if n <= 10000 else "10000+",
                "matches_shown": len(out), "matches": out}
    if op == "replace":
        limit = int(req.get("count") or 0)
        pieces, last, n, changes = [], 0, 0, []
        for m in pat.finditer(text):
            if limit and n >= limit:
                break
            try:
                rep = m.expand(req["repl"])
            except (re.error, IndexError) as e:
                raise ValueError(f"bad replacement template: {e}")
            pieces.append(text[last:m.start()])
            pieces.append(rep)
            last = m.end()
            n += 1
            if len(changes) < 20:
                changes.append({"at": [m.start(), m.end()], "before": _clip(m.group(0), 100), "after": _clip(rep, 100)})
        pieces.append(text[last:])
        res = "".join(pieces)
        return {"replacements": n, "changes_shown": changes, "result": res[:5000], "result_truncated": len(res) > 5000}
    if op == "split":
        parts = pat.split(text, maxsplit=int(req.get("maxsplit") or 0))
        return {"pieces": len(parts), "shown": [None if p is None else _clip(p, 200) for p in parts[:100]], "truncated": len(parts) > 100}
    raise ValueError("unknown op")


def _worker_main():
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_AS, (768 * 2 ** 20, 768 * 2 ** 20))
    except Exception:
        pass
    try:
        req = json.loads(sys.stdin.read())
        res = {"ok": _worker_run(req)}
    except re.error as e:
        res = {"error": f"invalid pattern: {e}" + (f" (at position {e.pos})" if getattr(e, "pos", None) is not None else "")}
    except MemoryError:
        res = {"error": "ran out of memory (pattern or input too heavy)"}
    except RecursionError:
        res = {"error": "pattern too deeply nested"}
    except Exception as e:
        res = {"error": f"{e}"}
    sys.stdout.write(json.dumps(res))


if __name__ == "__main__" and len(sys.argv) > 1 and sys.argv[1] == "--worker":
    _worker_main()
    sys.exit(0)

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server

s = Server("regex-lab", "0.1.0")


def run_safely(op, pattern, text, flags="", timeout=2.0, **extra):
    if not isinstance(pattern, str) or not pattern:
        raise ValueError("pattern must be a non-empty string")
    if len(pattern) > MAX_PATTERN:
        raise ValueError(f"pattern too long (limit {MAX_PATTERN} characters)")
    if len(text) > MAX_TEXT:
        raise ValueError(f"text too long (limit {MAX_TEXT} characters)")
    _flags(flags)
    timeout = float(timeout)
    if not 0.1 <= timeout <= 10:
        raise ValueError("timeout must be between 0.1 and 10 seconds")
    req = json.dumps({"op": op, "pattern": pattern, "text": text, "flags": flags, **extra})
    try:
        r = subprocess.run([sys.executable, "-I", os.path.abspath(__file__), "--worker"], input=req, capture_output=True,
                           text=True, timeout=timeout)  # subprocess.run kills the child on timeout
    except subprocess.TimeoutExpired:
        raise ValueError(f"regex killed after {timeout}s: likely catastrophic backtracking (nested or overlapping quantifiers such as (a+)+). Simplify the pattern or shorten the input.")
    if r.returncode != 0 and not r.stdout:
        raise ValueError("regex worker failed (probably out of memory)")
    try:
        res = json.loads(r.stdout)
    except ValueError:
        raise ValueError("regex worker returned no result")
    if "error" in res:
        raise ValueError(res["error"])
    return res["ok"]


ESC = {"d": "a digit (0-9)", "D": "anything except a digit", "w": "a word character (letter, digit or underscore)",
       "W": "anything except a word character", "s": "whitespace (space, tab, newline...)", "S": "anything except whitespace",
       "b": "a word boundary", "B": "not a word boundary", "A": "the very start of the text", "Z": "the very end of the text",
       "n": "a newline", "t": "a tab", "r": "a carriage return", "f": "a form feed", "v": "a vertical tab", "0": "a NUL character"}
GROUPS = [("?:", "non-capturing group"), ("?=", "lookahead: next must match (not consumed)"), ("?!", "negative lookahead: next must NOT match"),
          ("?<=", "lookbehind: preceding text must match"), ("?<!", "negative lookbehind: preceding text must NOT match"),
          ("?>", "atomic group (no backtracking into it)")]
QUANT_RX = re.compile(r"\{(\d*)(,?)(\d*)\}")


def _esc(pat, i):
    """Describe the escape starting at pat[i]=='\\\\'; return (text, meaning, next_i)."""
    if i + 1 >= len(pat):
        return "\\", "a lone backslash (invalid)", i + 1
    c = pat[i + 1]
    if c in ESC:
        return "\\" + c, ESC[c], i + 2
    if c.isdigit():
        j = i + 1
        while j < len(pat) and pat[j].isdigit() and j - i < 3:
            j += 1
        return pat[i:j], f"backreference to group {pat[i + 1:j]}", j
    if c == "x":
        return pat[i:i + 4], f"the character with hex code {pat[i + 2:i + 4]}", i + 4
    if c == "u":
        return pat[i:i + 6], f"the character U+{pat[i + 2:i + 6].upper()}", i + 6
    if c == "U":
        return pat[i:i + 10], f"the character U+{pat[i + 2:i + 10].upper()}", i + 10
    return "\\" + c, f"a literal {c!r}", i + 2


def _class(pat, i):
    j = i + 1
    neg = j < len(pat) and pat[j] == "^"
    if neg:
        j += 1
    start = j
    if j < len(pat) and pat[j] == "]":
        j += 1
    while j < len(pat) and pat[j] != "]":
        j += 2 if pat[j] == "\\" else 1
    body = pat[start:j]
    items, k = [], 0
    while k < len(body):
        if body[k] == "\\":
            t, m, k2 = _esc(body, k)
            items.append(m.replace("a literal ", ""))
            k = k2
        elif k + 2 < len(body) and body[k + 1] == "-":
            items.append(f"{body[k]!r} to {body[k + 2]!r}")
            k += 3
        else:
            items.append(repr(body[k]))
            k += 1
    return pat[i:j + 1], ("any one character EXCEPT: " if neg else "any one character from: ") + ", ".join(items), j + 1


def explain(pat):
    try:
        re.compile(pat)
    except re.error as e:
        raise ValueError(f"invalid pattern: {e}")
    out, i, depth, gno = [], 0, 0, 0
    stack, last_quantifiable, warnings = [], None, []

    def add(tok, meaning):
        out.append({"token": tok, "meaning": ("  " * depth) + meaning})

    while i < len(pat):
        c = pat[i]
        if c == "\\":
            t, m, i = _esc(pat, i)
            add(t, m if m.startswith(("backreference", "a word", "not a word", "the very")) else "matches " + m)
            last_quantifiable = False
        elif c == "[":
            t, m, i = _class(pat, i)
            add(t, m)
            last_quantifiable = False
        elif c == "(":
            rest = pat[i + 1:]
            if rest.startswith("?P<"):
                j = pat.index(">", i)
                gno += 1
                add(pat[i:j + 1], f"start capturing group {gno} named {pat[i + 4:j]!r}")
                i = j + 1
            elif rest.startswith("?P="):
                j = pat.index(")", i)
                add(pat[i:j + 1], f"backreference to the group named {pat[i + 4:j]!r}")
                i = j + 1
                last_quantifiable = True
                continue
            elif rest.startswith("?#"):
                j = pat.index(")", i)
                add(pat[i:j + 1], "comment (ignored)")
                i = j + 1
                continue
            elif rest.startswith("?("):
                j = pat.index(")", i)
                add(pat[i:j + 1], "conditional: if that group matched use the yes-branch, otherwise the no-branch (after |)")
                i = j + 1
            else:
                for pre, meaning in GROUPS:
                    if rest.startswith(pre):
                        add("(" + pre, "start " + meaning)
                        i += 1 + len(pre)
                        break
                else:
                    mm = re.match(r"\(\?([aimsxL]*)(?:-([imsx]*))?(\)|:)", pat[i:])
                    if mm:
                        add(mm.group(0), f"inline flags {mm.group(1) or ''}{'-' + mm.group(2) if mm.group(2) else ''}" + (" for the rest of the pattern" if mm.group(3) == ")" else " for this group"))
                        i += len(mm.group(0))
                        if mm.group(3) == ")":
                            continue
                    else:
                        gno += 1
                        add("(", f"start capturing group {gno}")
                        i += 1
            depth += 1
            stack.append(False)
            last_quantifiable = False
        elif c == ")":
            depth = max(0, depth - 1)
            inner = stack.pop() if stack else False
            add(")", "end group")
            i += 1
            last_quantifiable = "nested" if inner else True
        elif c == "|":
            add("|", "OR: either what is before or what follows")
            i += 1
            last_quantifiable = False
        elif c in "^$.":
            add(c, {"^": "start of the text (or of each line with the m flag)", "$": "end of the text (or of each line with the m flag)",
                    ".": "any single character except a newline (with s flag, including newline)"}[c])
            i += 1
            last_quantifiable = False
        elif c in "*+?" or (c == "{" and QUANT_RX.match(pat, i) and QUANT_RX.match(pat, i).group(0) not in ("{}", "{,}")):
            if c == "{":
                m = QUANT_RX.match(pat, i)
                lo, comma, hi = m.groups()
                tok = m.group(0)
                if not comma:
                    meaning, unb = f"exactly {lo} times", False
                elif not hi:
                    meaning, unb = f"{lo or 0} or more times", True
                else:
                    meaning, unb = f"between {lo or 0} and {hi} times", False
                i = m.end()
            else:
                tok = c
                meaning, unb = {"*": ("zero or more times", True), "+": ("one or more times", True), "?": ("optionally (zero or one time)", False)}[c]
                i += 1
            if i < len(pat) and pat[i] == "?":
                tok += "?"
                meaning += ", lazily (as few as possible)"
                i += 1
            elif i < len(pat) and pat[i] == "+":
                tok += "+"
                meaning += ", possessively (no backtracking, Python 3.11+)"
                i += 1
            if unb:
                if last_quantifiable == "nested":
                    warnings.append(f"nested unbounded repeat before '{tok}': patterns like (a+)+ can backtrack catastrophically on non-matching input")
                if stack:
                    stack[-1] = True
            add(tok, "repeat the previous item " + meaning)
            last_quantifiable = False
        else:
            j = i
            while j < len(pat) and pat[j] not in "\\[(|)^$.*+?{":
                j += 1
            if j == i:
                j = i + 1
            lit = pat[i:j]
            if j < len(pat) and (pat[j] in "*+?" or QUANT_RX.match(pat, j)) and len(lit) > 1:  # a quantifier binds to the last character only
                add(lit[:-1], f"the literal text {lit[:-1]!r}")
                lit = lit[-1]
            add(lit, f"the literal text {lit!r}")
            i = j
            last_quantifiable = True
    if stack:
        warnings.append("unclosed group")
    return {"pattern": pat, "capturing_groups": gno, "steps": out, "warnings": warnings,
            "note": "Python re dialect. With the x flag, whitespace and # comments in the pattern are ignored."}


TIMEOUT = {"type": "number", "description": "Seconds before the matching process is killed (default 2, max 10)"}
FL = {"type": "string", "description": "Flags: any of i m s x a"}


@s.tool("test", "Run a pattern against text (in a killable child process) and list matches with spans, groups and named groups. mode: findall (default), search, match, fullmatch.",
        {"pattern": {"type": "string"}, "text": {"type": "string"}, "flags": FL,
         "mode": {"type": "string", "enum": ["findall", "search", "match", "fullmatch"]}, "timeout": TIMEOUT}, ["pattern", "text"])
def test(pattern, text, flags="", mode="findall", timeout=2.0):
    return run_safely("test", pattern, text, flags, timeout, mode=mode)


@s.tool("replace_preview", "Preview re.sub with a Python replacement template (\\1, \\g<name>) without changing anything: shows the first changes and the result.",
        {"pattern": {"type": "string"}, "text": {"type": "string"}, "replacement": {"type": "string"}, "flags": FL,
         "count": {"type": "integer", "description": "max replacements (0 = all)"}, "timeout": TIMEOUT}, ["pattern", "text", "replacement"])
def replace_preview(pattern, text, replacement, flags="", count=0, timeout=2.0):
    return run_safely("replace", pattern, text, flags, timeout, repl=replacement, count=count)


@s.tool("split_preview", "Preview re.split(pattern, text): pieces (captured groups are included, as in Python).",
        {"pattern": {"type": "string"}, "text": {"type": "string"}, "flags": FL, "maxsplit": {"type": "integer"}, "timeout": TIMEOUT}, ["pattern", "text"])
def split_preview(pattern, text, flags="", maxsplit=0, timeout=2.0):
    return run_safely("split", pattern, text, flags, timeout, maxsplit=maxsplit)


@s.tool("explain", "Explain a pattern token by token in plain English (common Python syntax) and warn about nested unbounded repeats. Does not run the pattern.",
        {"pattern": {"type": "string"}}, ["pattern"])
def explain_tool(pattern):
    if not isinstance(pattern, str) or not pattern:
        raise ValueError("pattern must be a non-empty string")
    if len(pattern) > MAX_PATTERN:
        raise ValueError(f"pattern too long (limit {MAX_PATTERN} characters)")
    return explain(pattern)


@s.tool("escape", "Escape text so it matches literally inside a regex (re.escape).", {"text": {"type": "string"}}, ["text"])
def escape(text):
    if len(text) > MAX_TEXT:
        raise ValueError("text too long")
    return re.escape(text)


if __name__ == "__main__":
    s.run()
