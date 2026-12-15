#!/usr/bin/env python3
"""MCP server: lint .env files, compare .env with .env.example, and check .env patterns are git-ignored (key names only, never values)."""
# Output never contains a value: only key names, line numbers and (for suspected secrets in example files) a redacted
# preview of the first 4 characters plus the length. Limits: dotenv has no formal standard (python-dotenv, Node dotenv,
# docker compose and shells differ), so findings are portable-style advice, not a verdict for one parser. Variable
# expansion ($VAR), command substitution and multi-line values are only lightly checked. Secret detection in example
# files is heuristic (known token formats, or entropy next to a secret-like key name). check_gitignore reads root and
# nested .gitignore files with a basic matcher; it ignores .git/info/exclude and global ignores, and cannot tell
# whether a .env file was already committed (tracked files stay tracked even if now ignored).
import math, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _sandbox

s = Server("dotenv-lint", "0.1.0")
MAX_BYTES = 512 * 1024
MAX_ISSUES = 100
MAX_KEYS = 200
EXAMPLE_NAME = re.compile(r"example|sample|template|dist|defaults?$|\.schema", re.I)
SECRET_KEY = re.compile(r"secret|token|passw(or)?d|passwd|api[_-]?key|apikey|private|credential|auth|access[_-]?key|signing|encryption[_-]?key|salt", re.I)
KNOWN_SECRET = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36,}|\bgithub_pat_[A-Za-z0-9_]{22,}|"
                          r"\bxox[abprs]-[A-Za-z0-9-]{10,}|\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.")
PLACEHOLDER = re.compile(r"example|your[_-]|<|>|\$\{|\{\{|changeme|change-me|placeholder|xxxx|\*\*\*|dummy|redacted|replace|insert|todo|^(?:true|false|null|none)$", re.I)
LINE_RE = re.compile(r"^\s*(export\s+)?([^=]*?)(\s*)=(\s*)(.*)$")
URLISH = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")


def _entropy(t):
    n = len(t)
    return -sum(c / n * math.log2(c / n) for c in (t.count(ch) for ch in set(t))) if n else 0.0


def _find_close(cur, q):
    i = 0
    while i < len(cur):
        if q == '"' and cur[i] == "\\":
            i += 2
            continue
        if cur[i] == q:
            return i
        i += 1
    return None


def parse_env(text):
    """Return (entries, issues). Entries hold values internally; callers must not return them."""
    entries, issues = [], []

    def issue(line, sev, rule, msg, key=None):
        d = {"line": line, "severity": sev, "rule": rule, "message": msg}
        if key:
            d["key"] = key
        issues.append(d)
    if text.startswith("﻿"):
        issue(1, "warning", "bom", "file starts with a byte-order mark; some parsers read the first key name wrongly")
        text = text[1:]
    if "\r\n" in text:
        issue(None, "warning", "crlf-line-endings", "Windows (CRLF) line endings; values may gain a trailing carriage return in shells and some parsers")
    lines = text.split("\n")
    i = 0
    while i < len(lines):
        raw, ln = lines[i].rstrip("\r"), i + 1
        st = raw.strip()
        if not st or st.startswith("#"):
            i += 1
            continue
        m = LINE_RE.match(raw)
        if not m:
            issue(ln, "error", "syntax", "no '=' found; expected KEY=value")
            i += 1
            continue
        exp, key, sp1, sp2, rest = m.groups()
        if not key:
            issue(ln, "error", "syntax", "missing key name before '='")
            i += 1
            continue
        if re.search(r"\s", key):
            issue(ln, "error", "key-name", "key contains whitespace (or the line is not KEY=value)", key[:40])
            i += 1
            continue
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.\-]*", key):
            issue(ln, "error", "key-name", "key has characters most parsers reject (use letters, digits, underscore; not starting with a digit)", key[:40])
        elif re.search(r"[.\-]", key):
            issue(ln, "warning", "key-name", "key contains '.' or '-': not a valid shell variable name, so `source .env` and some tools will skip it", key)
        if sp1 or sp2:
            issue(ln, "warning", "spaces-around-equals", "spaces around '=': shells fail on this and parsers disagree about keeping the spaces", key)
        quote, value, closed_at = None, "", i
        if rest[:1] in ('"', "'") and rest:
            quote, cur, j = rest[0], rest[1:], i
            while True:
                end = _find_close(cur, quote)
                if end is not None:
                    value += cur[:end]
                    tail = cur[end + 1:].strip()
                    if tail and not tail.startswith("#"):
                        issue(ln, "warning", "text-after-quote", "unexpected text after the closing quote", key)
                    closed_at = j
                    break
                value += cur + "\n"
                j += 1
                if j >= len(lines):
                    closed_at = None
                    break
                cur = lines[j].rstrip("\r")
            if closed_at is None:
                issue(ln, "error", "unterminated-quote", f"{quote} opened here is never closed", key)
                i += 1
                continue
        else:
            value = "" if rest.lstrip().startswith("#") else re.split(r"\s+#", rest, maxsplit=1)[0].rstrip()
            if value:
                if re.search(r"\s", value):
                    issue(ln, "warning", "unquoted-space", "unquoted value contains spaces: wrap it in quotes", key)
                if "`" in value or "$(" in value:
                    issue(ln, "warning", "unquoted-special", "unquoted value contains a backtick or $( : may run a command when sourced by a shell", key)
                elif "$" in value:
                    issue(ln, "info", "unquoted-special", "unquoted value contains '$': some tools expand it as a variable; quote with single quotes to keep it literal", key)
                bad = set(re.findall(r"[;|<>()\\!*]", value if not URLISH.match(value) else ""))
                if bad:
                    issue(ln, "info", "unquoted-special", f"unquoted value contains shell-special characters {''.join(sorted(bad))}: quote it", key)
                if re.search(r"""["']""", value):
                    issue(ln, "info", "unquoted-special", "unquoted value contains a quote character; parsers treat it differently", key)
        entries.append({"key": key, "line": ln, "value": value, "quote": quote, "export": bool(exp)})
        i = closed_at + 1
    seen = {}
    for e in entries:
        seen.setdefault(e["key"], []).append(e["line"])
    for k, ls in seen.items():
        if len(ls) > 1:
            issue(ls[1], "warning", "duplicate-key", f"key defined {len(ls)} times (lines {', '.join(map(str, ls[:6]))}); most parsers keep the last one", k)
    if any(e["export"] for e in entries):
        issue(None, "info", "export-prefix", "'export KEY=value' lines work in shells but not in every dotenv parser (e.g. docker compose env_file)")
    return entries, issues


def _is_example(path, flag):
    if flag is not None:
        return bool(flag)
    return bool(EXAMPLE_NAME.search(os.path.basename(path)))


def _secretish(e):
    v = e["value"]
    if not v or "\n" in v:
        return bool(KNOWN_SECRET.search(v))
    if KNOWN_SECRET.search(v):
        return True
    if not SECRET_KEY.search(e["key"]) or PLACEHOLDER.search(v) or re.match(r"(?:https?:|\.{0,2}/)", v):
        return False
    return len(v) >= 16 and bool(re.search(r"\d", v)) and bool(re.search(r"[A-Za-z]", v)) and _entropy(v) >= 3.5


def _read(path):
    full = _sandbox.safe_path(path)  # bytes, not text mode, so CRLF line endings stay visible
    if not os.path.isfile(full):
        raise ValueError(f"not a file: {path}")
    if os.path.getsize(full) > MAX_BYTES:
        raise ValueError(f"file too large (limit {MAX_BYTES} bytes)")
    with open(full, "rb") as f:
        return f.read().decode("utf-8", "replace")


@s.tool("lint", "Lint one .env-style file: syntax errors, bad key names, spaces around '=', duplicate keys, empty values, unquoted special "
                "characters, CRLF/BOM, and (for example/template files) values that look like real secrets. Reports key names and line numbers only.",
        {"path": {"type": "string"}, "is_example": {"type": "boolean", "description": "force example-file rules on/off; default: guessed from the file name"}}, ["path"])
def lint(path, is_example=None):
    text = _read(path)
    entries, issues = parse_env(text)
    ex = _is_example(path, is_example)
    if ex:
        for e in entries:
            if _secretish(e):
                issues.append({"line": e["line"], "severity": "error", "rule": "likely-secret-in-example", "key": e["key"],
                               "message": "value looks like a real secret in an example file that is meant to be committed; replace with a placeholder and rotate it if real",
                               "preview": f"{e['value'][:4]}... (len {len(e['value'])})"})
    else:
        for e in entries:
            if e["value"] == "":
                issues.append({"line": e["line"], "severity": "info", "rule": "empty-value", "key": e["key"], "message": "empty value"})
    order = {"error": 0, "warning": 1, "info": 2}
    issues.sort(key=lambda x: (order[x["severity"]], x["line"] or 0))
    counts = {k: sum(1 for x in issues if x["severity"] == k) for k in order}
    return {"path": path, "treated_as_example": ex, "keys": len(entries), "counts": counts, "issues": issues[:MAX_ISSUES],
            "truncated": len(issues) > MAX_ISSUES, "note": "Values are never returned. Heuristic advice; dotenv parsers differ."}


@s.tool("compare_env", "Compare an example file with a real env file: keys missing from the env file, extra keys not in the example, and keys left empty. "
                       "Key names only; no values.",
        {"example_path": {"type": "string"}, "env_path": {"type": "string"}}, ["example_path", "env_path"])
def compare_env(example_path, env_path):
    ex, ex_issues = parse_env(_read(example_path))
    en, en_issues = parse_env(_read(env_path))
    ek, nk = {e["key"]: e for e in ex}, {e["key"]: e for e in en}
    missing = sorted(set(ek) - set(nk))
    extra = sorted(set(nk) - set(ek))
    empty = sorted(k for k, e in nk.items() if e["value"] == "" and k in ek)
    empty_required = [k for k in empty if ek[k]["value"] != ""]
    return {"in_sync": not missing and not extra, "example_keys": len(ek), "env_keys": len(nk),
            "missing_in_env": missing[:MAX_KEYS], "extra_in_env": extra[:MAX_KEYS], "empty_in_env": empty[:MAX_KEYS],
            "empty_but_example_has_default": empty_required[:MAX_KEYS],
            "syntax_errors": {"example": sum(1 for x in ex_issues if x["severity"] == "error"), "env": sum(1 for x in en_issues if x["severity"] == "error")},
            "truncated": max(len(missing), len(extra), len(empty)) > MAX_KEYS, "note": "Key names only; values are never read into the output."}


# ---- compact gitignore matcher (basic; see gitignore_gen for the longer description) ----
def _glob_regex(pat):
    out, i, n = [], 0, len(pat)
    while i < n:
        c = pat[i]
        if c == "*":
            if pat.startswith("**", i):
                if pat.startswith("**/", i) and (i == 0 or pat[i - 1] == "/"):
                    out.append("(?:.*/)?")
                    i += 3
                    continue
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
            i += 1
        elif c == "?":
            out.append("[^/]")
            i += 1
        elif c == "[":
            j = i + 1
            if j < n and pat[j] in "!^":
                j += 1
            if j < n and pat[j] == "]":
                j += 1
            while j < n and pat[j] != "]":
                j += 1
            if j >= n:
                out.append(re.escape(c))
                i += 1
            else:
                body = pat[i + 1:j]
                neg = body[:1] in ("!", "^") and body != ""
                body = (body[1:] if neg else body).replace("\\", "\\\\")
                out.append("[" + ("^" if neg else "") + body + "]")
                i = j + 1
        elif c == "\\" and i + 1 < n:
            out.append(re.escape(pat[i + 1]))
            i += 2
        else:
            out.append(re.escape(c))
            i += 1
    return "".join(out)


def _parse_rules(text):
    rules = []
    for line in text.splitlines():
        line = re.sub(r"(?<!\\)[ \t]+$", "", line.rstrip("\r\n"))
        if not line or line.startswith("#"):
            continue
        neg = line.startswith("!")
        if neg:
            line = line[1:]
        elif line.startswith("\\#"):
            line = line[1:]
        if line.startswith("\\!"):
            line = line[1:]
        dir_only = line.endswith("/")
        line = line.rstrip("/") if dir_only else line
        anchored = "/" in line
        line = line.lstrip("/")
        if line:
            try:
                rules.append((neg, dir_only, anchored, re.compile(_glob_regex(line) + r"\Z"), ("!" if neg else "") + line + ("/" if dir_only else "")))
            except re.error:
                pass
    return rules


def _verdict(rel, is_dir, rulesets):
    res = (False, None)
    for base, rules in rulesets:
        if base and not rel.startswith(base + "/"):
            continue
        sub = rel[len(base) + 1:] if base else rel
        for neg, dir_only, anchored, rx, text in rules:
            if (not dir_only or is_dir) and rx.match(sub if anchored else sub.rsplit("/", 1)[-1]):
                res = (not neg, text)
    return res


def _ignored(rel, is_dir, rulesets):
    parts = rel.split("/")
    for i in range(1, len(parts) + 1):
        ign, rule = _verdict("/".join(parts[:i]), is_dir if i == len(parts) else True, rulesets)
        if ign:
            return True, rule
    return False, None


CANONICAL = [".env", ".env.local", ".env.production", ".env.development", ".env.staging"]
EXAMPLES = [".env.example", ".env.sample", ".env.template"]


@s.tool("check_gitignore", "Check whether the folder's .gitignore files ignore .env files: tests the usual names (.env, .env.local, .env.production...) "
                           "and any real env files found (up to 3 levels deep), and warns if example files would be ignored by mistake.",
        {"root": {"type": "string", "description": "project folder, default '.'"}}, [])
def check_gitignore(root="."):
    base = _sandbox.safe_path(root)
    if not os.path.isdir(base):
        raise ValueError(f"not a folder: {root}")
    rel_root = os.path.relpath(base, _sandbox.root())
    rel_root = "" if rel_root == "." else rel_root
    cache = {}

    def rules_for(sub):
        if sub not in cache:
            try:
                cache[sub] = _parse_rules(_sandbox.read_text(os.path.join(rel_root, sub, ".gitignore"), 256 * 1024))
            except (ValueError, OSError):
                cache[sub] = None
        return cache[sub]

    def chain(rel):
        sets, cur = [], ""
        top = rules_for("")
        if top:
            sets.append(("", top))
        for part in rel.split("/")[:-1]:
            cur = f"{cur}/{part}" if cur else part
            r = rules_for(cur)
            if r:
                sets.append((cur, r))
        return sets
    found_file = rules_for("") is not None
    checks = []
    for name in CANONICAL:
        ign, rule = _ignored(name, False, chain(name))
        checks.append({"path": name, "ignored": ign, "rule": rule})
    example_warn = []
    for name in EXAMPLES:
        if not os.path.exists(os.path.join(base, name)):
            continue
        ign, rule = _ignored(name, False, chain(name))
        if ign:
            example_warn.append({"path": name, "rule": rule, "message": "example file would be ignored; add a '!' exception so it stays in the repo"})
    existing, n = [], 0
    for rel, full in _sandbox.walk(root, max_files=5000):
        depth = rel[len(rel_root) + 1:].count("/") if rel_root else rel.count("/")
        name = os.path.basename(rel)
        if depth > 3 or not re.match(r"^\.env(\..+)?$", name) or EXAMPLE_NAME.search(name):
            continue
        sub = rel[len(rel_root) + 1:] if rel_root else rel
        ign, rule = _ignored(sub, False, chain(sub))
        existing.append({"path": sub, "ignored": ign, "rule": rule})
        n += 1
        if n >= 100:
            break
    unprotected = [x["path"] for x in checks + existing if not x["ignored"]]
    ok = found_file and not unprotected
    sugg = [] if ok else ([".env", ".env.*", "!.env.example"] if not found_file or unprotected else [])
    return {"root": rel_root or ".", "gitignore_found": found_file, "ok": ok, "usual_names": checks, "existing_env_files": existing,
            "not_ignored": unprotected, "example_files_ignored": example_warn, "suggested_lines": sugg,
            "limits": "Reads .gitignore files in the folder tree only; cannot tell if a file is already committed (run `git ls-files` yourself)."}


if __name__ == "__main__":
    s.run()
