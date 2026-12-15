#!/usr/bin/env python3
"""MCP server: offline heuristic linter for Apache .htaccess (and a basic php.ini checker), with rule explainer and redirect simulator.

This is a heuristic linter, NOT an Apache engine. It reads text you supply (or a file inside MCP_ROOT), never contacts a server and
never modifies anything. Regexes are checked with Python's `re`, which differs from Apache's PCRE; per-directory (.htaccess) rewrite
semantics are simplified; the redirect simulator supports only a documented subset (RewriteRule/RewriteCond on HTTPS, HTTP_HOST,
SERVER_PORT, REQUEST_URI, QUERY_STRING, plus Redirect/RedirectMatch) and lists what it skipped. Always test changes on a staging copy.
"""
import os, re, sys
from urllib.parse import urlsplit
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _sandbox

s = Server("htaccess-lint", "0.1.0")
MAX_TEXT = 200 * 1024
MAX_FINDINGS = 50
HOP_LIMIT = 10  # mirrors Apache's default LimitInternalRecursion of 10 (https://httpd.apache.org/docs/2.4/mod/core.html#limitinternalrecursion)
ENGINE_NOTE = ("Heuristic linter, not an Apache engine: findings are leads to check, regexes are tested with Python's re (not PCRE), "
               "and server-level config, other .htaccess files and module availability are not known.")
# Apache 2.2 access control syntax is deprecated in 2.4 (mod_access_compat): https://httpd.apache.org/docs/2.4/upgrading.html
OLD_ACCESS = ("order", "allow", "deny", "satisfy")
# php.ini directives removed or deprecated in various PHP releases. Source: PHP manual migration appendices,
# https://www.php.net/manual/en/appendices.php (offline build: not re-checked online; status depends on your PHP version).
DEPRECATED_INI = {
    "register_globals": "removed in PHP 5.4", "magic_quotes_gpc": "removed in PHP 5.4", "magic_quotes_runtime": "removed in PHP 5.4",
    "magic_quotes_sybase": "removed in PHP 5.4", "safe_mode": "removed in PHP 5.4", "safe_mode_gid": "removed in PHP 5.4",
    "allow_call_time_pass_reference": "removed in PHP 5.4", "y2k_compliance": "removed in PHP 5.4", "register_long_arrays": "removed in PHP 5.4",
    "asp_tags": "removed in PHP 7.0", "define_syslog_variables": "removed in PHP 5.4", "track_errors": "removed in PHP 8.0",
    "always_populate_raw_post_data": "removed in PHP 7.0", "session.bug_compat_42": "removed in PHP 5.4", "session.bug_compat_warn": "removed in PHP 5.4",
    "mbstring.internal_encoding": "deprecated since PHP 5.6 (use default_charset)", "mbstring.http_input": "deprecated since PHP 5.6",
    "mbstring.http_output": "deprecated since PHP 5.6", "iconv.input_encoding": "deprecated since PHP 5.6", "iconv.output_encoding": "deprecated since PHP 5.6",
    "iconv.internal_encoding": "deprecated since PHP 5.6", "mbstring.func_overload": "removed in PHP 8.0", "pcre.jit": None,
    "xsl.security_prefs": None, "enable_dl": None,
}
DEPRECATED_INI = {k: v for k, v in DEPRECATED_INI.items() if v}


def _f(level, line, code, msg):
    return {"line": line, "level": level, "code": code, "message": msg}


def _get_text(text, path):
    if bool(text) == bool(path):
        raise ValueError("give exactly one of text or path")
    if path:
        return _sandbox.read_text(path, MAX_TEXT)
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    if len(text) > MAX_TEXT:
        raise ValueError(f"text too large (limit {MAX_TEXT} characters)")
    return text


# ---------------------------------------------------------------- parsing
def _tokens(line):
    """Split an Apache directive line into arguments (double quotes group; backslash-space is a literal space; other backslashes kept)."""
    out, cur, i, q, have = [], [], 0, False, False
    while i < len(line):
        c = line[i]
        if q:
            if c == "\\" and i + 1 < len(line) and line[i + 1] in '"\\':
                cur.append(line[i + 1]); i += 2; continue
            if c == '"':
                q = False
            else:
                cur.append(c)
        elif c == '"':
            q, have = True, True
        elif c == "\\" and i + 1 < len(line) and line[i + 1] == " ":
            cur.append(" "); have = True; i += 2; continue
        elif c.isspace():
            if cur or have:
                out.append("".join(cur)); cur, have = [], False
        else:
            cur.append(c)
        i += 1
    if cur or have:
        out.append("".join(cur))
    return out


def parse_directives(text):
    """Return a list of directive dicts with logical-line joining and comment stripping."""
    out, buf, start = [], "", 0
    for n, raw in enumerate(text.splitlines(), 1):
        if not buf:
            start = n
        st = raw.rstrip()
        if st.endswith("\\") and not st.endswith("\\\\"):
            buf += st[:-1] + " "
            continue
        full = (buf + raw).strip(); buf = ""
        if not full or full.startswith("#"):
            continue
        d = {"line": start, "raw": full}
        m = re.match(r"^<\s*(/?)\s*([A-Za-z][A-Za-z0-9_]*)\s*(.*?)\s*>$", full)
        if m:
            d.update(container=m.group(2).lower(), close=bool(m.group(1)), args=_tokens(m.group(3)), name=None)
        else:
            t = _tokens(full)
            d.update(name=t[0].lower() if t else "", args=t[1:], container=None, close=False)
        out.append(d)
    if buf.strip():
        out.append({"line": start, "raw": buf.strip(), "name": "", "args": [], "container": None, "close": False})
    return out


def _flags(args):
    """If last arg looks like [flags], return (rest_args, [(name, value)])."""
    if args and args[-1].startswith("[") and args[-1].endswith("]"):
        fl = []
        for f in args[-1][1:-1].split(","):
            f = f.strip()
            if f:
                k, _, v = f.partition("=")
                fl.append((k.strip().lower(), v.strip()))
        return args[:-1], fl
    return args, []


def _is_catchall(p):
    p = p.lstrip("!")
    return p in ("^(.*)$", "(.*)", "^(.*)", "^.*$", ".*", "^", "^(.+)$", "(.+)", "^/?(.*)$", "^/(.*)$", "^.*", "^(.*)/?$", "(.*)$", "^.+$")


def _collect_rules(dirs):
    """Group RewriteCond lines with the RewriteRule that follows them."""
    rules, conds, orphans = [], [], []
    for d in dirs:
        if d["name"] == "rewritecond":
            conds.append(d)
        elif d["name"] == "rewriterule":
            rest, fl = _flags(d["args"])
            rules.append({"d": d, "conds": conds, "pattern": rest[0] if rest else "", "sub": rest[1] if len(rest) > 1 else None,
                          "nargs": len(rest), "flags": fl, "fnames": {k for k, _ in fl}})
            conds = []
        else:
            if conds:
                orphans.extend(conds)
            conds = []
    orphans.extend(conds)
    return rules, orphans


# ---------------------------------------------------------------- lint_htaccess
def lint_htaccess_text(text):
    dirs = parse_directives(text)
    F = []
    rules, orphans = _collect_rules(dirs)
    # containers
    stack = []
    for d in dirs:
        if d["container"]:
            if d["close"]:
                if not stack:
                    F.append(_f("error", d["line"], "unmatched-close", f"closing </{d['container']}> has no matching opening tag"))
                elif stack[-1][0] != d["container"]:
                    F.append(_f("error", d["line"], "unmatched-close", f"closing </{d['container']}> does not match <{stack[-1][0]}> opened on line {stack[-1][1]}"))
                    if any(x[0] == d["container"] for x in stack):
                        while stack and stack.pop()[0] != d["container"]:
                            pass
                else:
                    stack.pop()
            else:
                stack.append((d["container"], d["line"], " ".join(d["args"])))
    for name, ln, args in stack:
        F.append(_f("error", ln, "unclosed-container", f"<{name}> opened here is never closed (e.g. an unmatched <IfModule>)"))
    # engine
    engine_on, engine_lines, first_rule_before = False, [], None
    for d in dirs:
        if d["name"] == "rewriteengine":
            v = (d["args"][0].lower() if d["args"] else "")
            if v not in ("on", "off"):
                F.append(_f("error", d["line"], "rewriteengine-value", "RewriteEngine must be On or Off"))
            elif v == "on":
                if engine_lines:
                    F.append(_f("warn", d["line"], "duplicate-rewriteengine", f"duplicate 'RewriteEngine On' (first on line {engine_lines[0]}); one is enough"))
                engine_lines.append(d["line"]); engine_on = True
            else:
                engine_on = False
        elif d["name"] == "rewriterule" and not engine_on and first_rule_before is None:
            first_rule_before = d["line"]
    if first_rule_before is not None:
        F.append(_f("warn", first_rule_before, "rewrite-without-engine", "RewriteRule used before any 'RewriteEngine On' in this file; rules are ignored unless the engine is enabled or inherited"))
    for c in orphans:
        F.append(_f("warn", c["line"], "orphan-rewritecond", "RewriteCond is not followed directly by a RewriteRule, so it has no effect"))
    # rules
    last_rule = rules[-1] if rules else None
    https_idx = None
    for i, r in enumerate(rules):
        d, ln = r["d"], r["d"]["line"]
        if r["nargs"] != 2:
            F.append(_f("error", ln, "rewriterule-args", "RewriteRule needs a pattern and a substitution: RewriteRule pattern substitution [flags]"))
            continue
        try:
            re.compile(r["pattern"].lstrip("!"))
        except re.error as e:
            F.append(_f("warn", ln, "regex", f"pattern {r['pattern'][:60]!r} may not be a valid regex ({e}); checked with Python re, which differs from PCRE"))
        for k in r["fnames"]:
            if k not in FLAG_HELP:
                F.append(_f("warn", ln, "unknown-flag", f"unknown RewriteRule flag {k!r}"))
        term = r["fnames"] & {"l", "end", "f", "g"}
        isredir = "r" in r["fnames"]
        if not term and r is not last_rule:
            F.append(_f("warn" if isredir else "info", ln, "missing-L",
                        "redirect rule has no [L]: later rules may still run on the rewritten URL" if isredir else "rule has no [L] or [END]: processing continues with the next rule (fine only if intended)"))
        no_conds = not r["conds"]
        if isredir and no_conds and _is_catchall(r["pattern"]) and r["sub"] is not None:
            sub = r["sub"]
            if sub in ("/$1", "$1", "/%{REQUEST_URI}") or re.match(r"^https?://%\{HTTP_HOST\}(/\$1|%\{REQUEST_URI\})$", sub, re.I):
                F.append(_f("error", ln, "redirect-loop", "unconditional catch-all redirect to the same path: this redirects every request to itself and loops (add a RewriteCond or change the target)"))
        hostile = [c for c in r["conds"] if re.search(r"%\{(HTTPS|SERVER_PORT|HTTP:X-Forwarded-Proto)\}", c["raw"], re.I)]
        if hostile and r["sub"] and r["sub"].lower().startswith("https://") and https_idx is None:
            https_idx = i
            for j in range(i):
                e = rules[j]
                filetests = all(re.search(r"\s!?-[fdlsF]\b", c["raw"]) for c in e["conds"])
                if _is_catchall(e["pattern"]) and (e["fnames"] & {"l", "end", "r"}) and filetests:
                    F.append(_f("warn", ln, "https-after-catchall",
                                f"http->https rule comes after the catch-all rule on line {e['d']['line']}, which can stop processing before this one is reached; put the https redirect first"))
                    break
    if rules and engine_lines and https_idx is None:
        F.append(_f("info", rules[0]["d"]["line"], "hint-https", "no http->https redirect rule found (RewriteCond %{HTTPS} off ... https://%{HTTP_HOST}%{REQUEST_URI}); ignore if the host or CDN does this"))
    if rules and not any(re.search(r"%\{HTTP_HOST\}", c["raw"], re.I) for r in rules for c in r["conds"]):
        F.append(_f("info", rules[0]["d"]["line"], "hint-www", "no www/non-www canonical redirect found (RewriteCond %{HTTP_HOST} ...); pick one hostname so search engines see one site"))
    if rules and not any(re.search(r"/\$|\(\.\*\)/\?\$|/\?\$", r["pattern"]) for r in rules) and not any(d["name"] == "directoryslash" for d in dirs):
        F.append(_f("info", rules[0]["d"]["line"], "hint-trailing-slash", "no trailing-slash rule found; Apache's DirectorySlash adds slashes to real directories, but virtual URLs may need a rule for one consistent form"))
    # access control + php + cache
    old_lines = [d["line"] for d in dirs if d["name"] in OLD_ACCESS]
    if old_lines:
        F.append(_f("warn", old_lines[0], "apache22-access", f"Order/Allow/Deny/Satisfy (Apache 2.2 syntax) on {len(old_lines)} line(s) {old_lines[:10]}: deprecated in Apache 2.4 and needs mod_access_compat; use 'Require all granted/denied' or 'Require ip ...'"))
    ctr, expires_on, has_expires = [], False, []
    for d in dirs:
        if d["container"]:
            if not d["close"]:
                ctr.append(d["container"] + " " + " ".join(d["args"]).lower())
            elif ctr:
                ctr.pop()
            continue
        nm = d["name"]
        if nm in ("php_value", "php_flag", "php_admin_value", "php_admin_flag") and not any("php" in c for c in ctr):
            F.append(_f("info", d["line"], "php-handler", f"{nm} only works when PHP runs as an Apache module (mod_php). Under CGI/FastCGI/PHP-FPM it causes a 500 error; use .user.ini or php.ini there, or wrap in <IfModule mod_php.c>"))
        elif nm == "expiresactive":
            if not d["args"] or d["args"][0].lower() not in ("on", "off"):
                F.append(_f("error", d["line"], "expires-syntax", "ExpiresActive must be On or Off"))
            elif d["args"][0].lower() == "on":
                expires_on = True
        elif nm in ("expiresbytype", "expiresdefault"):
            has_expires.append(d["line"])
            args = d["args"]
            if nm == "expiresbytype":
                if len(args) < 2 or not re.match(r"^[\w.+-]+/[\w.+*-]+$", args[0]):
                    F.append(_f("error", d["line"], "expires-syntax", 'ExpiresByType needs a MIME type and a period: ExpiresByType image/png "access plus 1 month"'))
                    continue
                period = " ".join(args[1:])
            else:
                if not args:
                    F.append(_f("error", d["line"], "expires-syntax", 'ExpiresDefault needs a period: ExpiresDefault "access plus 1 month"'))
                    continue
                period = " ".join(args)
            if not (re.match(r"^(access|now|modification)\s+plus(\s+\d+\s+(years?|months?|weeks?|days?|hours?|minutes?|seconds?))+$", period.strip(), re.I) or re.match(r"^[AM]\d+$", period.strip())):
                F.append(_f("error", d["line"], "expires-syntax", f"bad expiry period {period[:60]!r}; use e.g. \"access plus 1 month\" (or A<seconds>)"))
        elif nm == "header" and [a for a in d["args"] if a.lower() not in ("always", "onsuccess")][:1] and [a for a in d["args"] if a.lower() not in ("always", "onsuccess")][0].lower() in ("set", "append", "merge", "add"):
            joined = " ".join(d["args"])
            if re.search(r"cache-control", joined, re.I):
                for m in re.finditer(r"(max-age|s-maxage)=([^\s,\"]*)", joined, re.I):
                    if not m.group(2).isdigit():
                        F.append(_f("error", d["line"], "cache-syntax", f"Cache-Control {m.group(1)} must be a whole number of seconds (got {m.group(2)[:20]!r})"))
                if re.search(r"no-store|no-cache", joined, re.I) and re.search(r"max-age=[1-9]", joined, re.I):
                    F.append(_f("info", d["line"], "cache-conflict", "Cache-Control mixes no-cache/no-store with a positive max-age; the combination is confusing"))
    if has_expires and not expires_on:
        F.append(_f("warn", has_expires[0], "expires-inactive", "ExpiresByType/ExpiresDefault used without 'ExpiresActive On'; they do nothing"))
    return F, len(dirs)


def _result(F, n, extra=None):
    F = sorted(F, key=lambda x: (x["line"] or 0, x["code"]))
    counts = {lv: sum(1 for x in F if x["level"] == lv) for lv in ("error", "warn", "info")}
    out = {"directives_checked": n, "counts": counts, "findings": F[:MAX_FINDINGS], "truncated": max(0, len(F) - MAX_FINDINGS), "note": ENGINE_NOTE}
    if extra:
        out.update(extra)
    return out


@s.tool("lint_htaccess", "Heuristic lint of Apache .htaccess text (or a file under MCP_ROOT): redirect loops, missing [L], http->https rule order, Apache 2.2 Order/Allow/Deny, duplicate RewriteEngine, php_value under CGI/FPM, www/trailing-slash hints, bad Expires/Cache-Control syntax, unmatched <IfModule>. Not an Apache engine.",
        {"text": {"type": "string", "description": ".htaccess contents (give this OR path)"}, "path": {"type": "string", "description": "file inside MCP_ROOT"}})
def lint_htaccess(text=None, path=None):
    F, n = lint_htaccess_text(_get_text(text, path))
    return _result(F, n)


# ---------------------------------------------------------------- explain_rule
FLAG_HELP = {
    "l": "Last: stop processing further rules in this pass", "end": "End: stop all rewrite processing, including the per-directory restart (Apache 2.3.9+)",
    "r": "Redirect: send the browser to the new URL (default status 302 unless R=301 etc.)", "nc": "No case: ignore upper/lower case",
    "qsa": "Query string append: keep the original ?query and add the new one", "qsd": "Query string discard: drop the original query string",
    "qsl": "Query string last: use the last ? as the query separator", "f": "Forbidden: return 403", "g": "Gone: return 410",
    "ne": "No escape: do not URL-encode special characters in the output", "pt": "Pass through to other URL-mapping modules", "p": "Proxy: hand the request to mod_proxy",
    "c": "Chain: run the next rule only if this one matched", "s": "Skip the next N rules when this one matches", "t": "Force this MIME type", "e": "Set an environment variable",
    "n": "Next: restart the rewrite pass from the first rule (can loop)", "co": "Set a cookie", "b": "Escape back-references when substituting", "h": "Force a handler",
    "ns": "Skip when the request is an internal sub-request", "dpi": "Discard the path info after a rewrite", "nosubreq": "Skip for internal sub-requests", "or": "Combine with the next RewriteCond using OR instead of AND",
    "nv": "No vary header", "unsafeallow3f": "Allow an encoded ? in the result", "bnp": "Escape backreferences with no plus conversion", "bctls": "Escape control characters", "unsafeprefixstat": "Allow unsafe prefix stat",
    "-": "", "ls": "",
}
VARS = {"HTTPS": "whether the connection is HTTPS (on/off)", "HTTP_HOST": "the Host header (the site name requested)", "SERVER_PORT": "the port the request arrived on",
        "REQUEST_URI": "the path of the request (no query string)", "QUERY_STRING": "the part after ?", "REQUEST_FILENAME": "the file path Apache mapped the request to",
        "THE_REQUEST": "the full request line, e.g. GET /a HTTP/1.1", "REMOTE_ADDR": "the visitor's IP address", "HTTP_USER_AGENT": "the visitor's User-Agent header",
        "HTTP_REFERER": "the Referer header", "REQUEST_METHOD": "the HTTP method", "SERVER_NAME": "the configured server name"}
STATUS_WORDS = {"permanent": 301, "temp": 302, "seeother": 303, "gone": 410}


def _status(v, default=302):
    if v is None or v == "":
        return default
    if v.isdigit():
        return int(v)
    return STATUS_WORDS.get(v.lower(), default)


def _flag_list(fl):
    out = []
    for k, v in fl:
        base = FLAG_HELP.get(k)
        txt = base if base is not None else "unknown flag"
        if k == "r":
            txt = f"Redirect: send the browser to the new URL with HTTP status {_status(v)}"
        elif k in ("e", "t", "s", "co", "h") and v:
            txt += f" ({v})"
        out.append({"flag": k.upper() + (f"={v}" if v else ""), "meaning": txt})
    return out


def explain_line(line):
    if not isinstance(line, str) or not line.strip():
        raise ValueError("line is required")
    if len(line) > 2000:
        raise ValueError("line too long (limit 2000 characters)")
    t = _tokens(line.strip())
    nm, args = t[0].lower(), t[1:]
    notes = ["Plain-English guide from a heuristic reader, not Apache itself; verify on a test copy."]
    if nm == "rewriterule":
        rest, fl = _flags(args)
        if len(rest) != 2:
            raise ValueError("RewriteRule needs: pattern substitution [flags]")
        pat, sub = rest
        neg = pat.startswith("!")
        fnames = {k for k, _ in fl}
        cond = f"the requested path (in .htaccess: relative to its folder, without leading slash or query string) does NOT match `{pat[1:]}`" if neg else f"the requested path (in .htaccess: relative to its folder, without leading slash or query string) matches the regular expression `{pat}`"
        if "f" in fnames:
            act = "answer 403 Forbidden"
        elif "g" in fnames:
            act = "answer 410 Gone"
        elif sub == "-":
            act = "leave the URL unchanged (the flags below still apply)"
        elif "r" in fnames:
            rv = dict(fl).get("r")
            tgt = sub if re.match(r"^[a-z][a-z0-9+.-]*://", sub, re.I) else f"{sub} (on the same site)"
            act = f"send the browser to {tgt} with status {_status(rv)}; the address bar changes"
        elif re.match(r"^https?://", sub, re.I):
            act = f"redirect to {sub} (an absolute URL in the substitution forces an external redirect)"
        else:
            act = f"silently serve {sub} instead (internal rewrite; the address bar does not change)"
        summary = f"If {cond}, then {act}."
        if re.search(r"\$\d", sub):
            notes.append("$1, $2... in the substitution are the (bracketed) groups captured from the pattern.")
        if "%{" in sub:
            notes.append("%{NAME} in the substitution is a server variable such as HTTP_HOST or REQUEST_URI.")
        if not (fnames & {"l", "end", "f", "g"}):
            notes.append("No [L]/[END]: later rules can still change the result.")
        return {"directive": "RewriteRule", "pattern": pat, "substitution": sub, "summary": summary, "flags": _flag_list(fl), "notes": notes}
    if nm == "rewritecond":
        rest, fl = _flags(args)
        if len(rest) != 2:
            raise ValueError("RewriteCond needs: TestString CondPattern [flags]")
        ts, cp = rest
        names = re.findall(r"%\{([^}]+)\}", ts)
        what = ", ".join(f"%{{{n}}} = {VARS.get(n.upper(), 'a server variable or header')}" for n in names) or f"the text `{ts}`"
        neg = cp.startswith("!")
        c = cp[1:] if neg else cp
        ft = {"-f": "an existing regular file", "-d": "an existing directory", "-l": "a symbolic link", "-s": "a non-empty file", "-F": "a file that passes access checks", "-U": "a URL that passes access checks"}
        if c in ft:
            test = ft[c]
        elif c.startswith("="):
            test = f"is exactly `{c[1:]}`"
        elif c[:1] in "<>" and len(c) > 1:
            test = f"sorts {'before' if c[0] == '<' else 'after'} `{c[1:]}` alphabetically"
        else:
            test = f"matches the regular expression `{c}`"
        if c in ft:
            summary = f"Only continue to the next RewriteRule if the value ({what}) {'is NOT ' if neg else 'is '}{test}."
        else:
            summary = f"Only continue to the next RewriteRule if the value ({what}) {(test.replace('is exactly', 'is NOT exactly').replace('sorts', 'does NOT sort').replace('matches', 'does NOT match') if neg else test)}."
        fn = {k for k, _ in fl}
        if "or" in fn:
            notes.append("[OR]: this condition and the next are alternatives (either can be true); without OR all conditions must be true.")
        notes.append("A RewriteCond only applies to the single RewriteRule that follows it.")
        return {"directive": "RewriteCond", "test_string": ts, "cond_pattern": cp, "summary": summary, "flags": _flag_list(fl), "notes": notes}
    if nm in ("redirect", "redirectpermanent", "redirecttemp", "redirectmatch"):
        a = list(args)
        status = {"redirectpermanent": 301, "redirecttemp": 302}.get(nm, 302)
        gone = False
        if nm in ("redirect", "redirectmatch") and a and (a[0].isdigit() or a[0].lower() in STATUS_WORDS):
            status = _status(a[0]); gone = a[0].lower() == "gone" or status == 410; a = a[1:]
        if (gone and len(a) < 1) or (not gone and len(a) != 2):
            raise ValueError(f"{t[0]} needs: [status] source target")
        src = a[0]
        tgt = a[1] if len(a) > 1 else None
        what = f"paths matching the regular expression `{src}`" if nm == "redirectmatch" else f"any path starting with `{src}`"
        if gone:
            summary = f"Answer 410 Gone for {what}."
        else:
            summary = f"Send the browser to {tgt} with status {status} ({'permanent' if status == 301 else 'temporary' if status in (302, 307) else 'see other' if status == 303 else 'redirect'}) for {what}."
            summary += " The rest of the path after the match is appended to the target." if nm != "redirectmatch" else " $1, $2 in the target are the captured groups."
        return {"directive": t[0], "summary": summary, "status": 410 if gone else status, "notes": notes + ["mod_alias directives; they are separate from mod_rewrite and can run in a different order from RewriteRules."]}
    if nm in ("rewritebase", "rewriteengine"):
        return {"directive": t[0], "summary": {"rewritebase": f"Sets the URL prefix `{args[0] if args else ''}` that relative RewriteRule substitutions are built from.", "rewriteengine": f"Turns the rewrite engine {args[0] if args else '?'} for this folder."}[nm], "notes": notes}
    raise ValueError(f"explain_rule understands RewriteRule, RewriteCond, Redirect, RedirectMatch, RedirectPermanent, RedirectTemp, RewriteBase, RewriteEngine (got {t[0]!r})")


@s.tool("explain_rule", "Explain one RewriteRule / RewriteCond / Redirect / RedirectMatch line (and its flags) in plain English. Heuristic reader, not Apache.",
        {"line": {"type": "string", "description": "a single directive line"}}, ["line"])
def explain_rule(line):
    return explain_line(line)


# ---------------------------------------------------------------- simulate_redirect
SIM_SUBSET = ("Supported subset: RewriteEngine, RewriteRule (per-directory .htaccess semantics, pattern matched without the leading slash, RewriteBase assumed '/'), "
              "RewriteCond on %{HTTPS}, %{HTTP_HOST}, %{SERVER_PORT}, %{REQUEST_URI}, %{QUERY_STRING} with regex, =string, ! and [NC,OR], "
              "flags L, END, R[=code], NC, QSA, QSD, F, G, plus Redirect/RedirectPermanent/RedirectTemp/RedirectMatch. Anything else is skipped and listed. "
              "Redirects to another host stop the walk. File-existence tests (-f/-d) cannot be known, so rules that depend on them are skipped.")
SIM_VARS = ("https", "http_host", "server_port", "request_uri", "query_string")


def _simvars(u):
    https = u["scheme"] == "https"
    return {"https": "on" if https else "off", "http_host": u["host"], "server_port": str(u["port"] or (443 if https else 80)),
            "request_uri": u["path"], "query_string": u["query"]}


def _expand(tmpl, rule_m, cond_m, vs):
    """Expand $N, %N, %{VAR}. Returns None when an unsupported variable is used."""
    bad = []

    def var(m):
        k = m.group(1).lower()
        if k in vs:
            return vs[k]
        bad.append(k); return ""
    out = re.sub(r"%\{([A-Za-z_:\-]+)\}", var, tmpl)
    out = re.sub(r"\$(\d)", lambda m: (rule_m.group(int(m.group(1))) or "") if rule_m is not None and int(m.group(1)) <= (rule_m.re.groups) else "", out)
    out = re.sub(r"%(\d)", lambda m: (cond_m.group(int(m.group(1))) or "") if cond_m is not None and int(m.group(1)) <= cond_m.re.groups else "", out)
    return None if bad else out


def _eval_conds(conds, vs):
    """Return (ok, last_match, unsupported_reason)."""
    groups, cur, last = [], [], None
    for c in conds:
        rest, fl = _flags(c["args"])
        if len(rest) != 2:
            return None, None, "malformed RewriteCond"
        ts, cp = rest
        names = re.findall(r"%\{([^}]+)\}", ts)
        if any(n.lower() not in vs for n in names) or (not names and "%" in ts and not re.search(r"%\d", ts)):
            return None, None, f"RewriteCond on {ts}"
        val = _expand(ts, None, last, vs)
        if val is None:
            return None, None, f"RewriteCond on {ts}"
        neg = cp.startswith("!")
        pat = cp[1:] if neg else cp
        if re.match(r"^-[a-zA-Z]$", pat):
            return None, None, f"RewriteCond file test {cp} (filesystem unknown)"
        flg = {k for k, _ in fl}
        if pat.startswith("="):
            ok, m = val == pat[1:], None
        elif pat[:1] in "<>" and len(pat) > 1:
            return None, None, f"RewriteCond lexical comparison {cp}"
        else:
            try:
                m = re.search(pat, val, re.I if "nc" in flg else 0)
            except re.error:
                return None, None, f"RewriteCond regex {cp!r} not valid in Python re"
            ok = bool(m)
        if neg:
            ok, m = (not ok), None
        if ok and m is not None:
            last = m
        cur.append(ok)
        if "or" not in flg:
            groups.append(any(cur)); cur = []
    if cur:
        groups.append(any(cur))
    return all(groups), last, None


def _split_url(url):
    if not isinstance(url, str) or not url.strip():
        raise ValueError("url is required")
    u = urlsplit(url.strip())
    if u.scheme not in ("http", "https") or not u.hostname:
        raise ValueError("url must be an absolute http(s) URL such as https://example.com/old")
    return {"scheme": u.scheme, "host": u.netloc.lower(), "port": u.port, "path": u.path or "/", "query": u.query}


def _join_url(u):
    return f"{u['scheme']}://{u['host']}{u['path']}" + (f"?{u['query']}" if u["query"] else "")


def _apply_target(u, target, status):
    """Build the new URL dict from a redirect target (absolute URL or path)."""
    if re.match(r"^https?://", target, re.I):
        n = _split_url(target)
        return n
    sp = urlsplit(target)
    n = dict(u)
    n["path"] = sp.path if sp.path.startswith("/") else "/" + sp.path
    n["query"] = sp.query
    return n


def simulate(rules_text, url, hop_limit=HOP_LIMIT):
    dirs = parse_directives(rules_text)
    skipped = {}

    def skip(why, line):
        skipped.setdefault(why, []).append(line)
    # flatten: drop contents of unsupported containers, keep IfModule transparent
    items, depth_skip, ctr = [], 0, []
    for d in dirs:
        if d["container"]:
            if d["close"]:
                if ctr:
                    c = ctr.pop()
                    if c == "skip":
                        depth_skip -= 1
            else:
                if d["container"] in ("ifmodule", "ifdefine"):
                    ctr.append("ok")
                else:
                    ctr.append("skip"); depth_skip += 1
                    skip(f"<{d['container']}> block contents", d["line"])
            continue
        if depth_skip:
            continue
        items.append(d)
    engine, seq, conds = False, [], []
    for d in items:
        nm = d["name"]
        if nm == "rewriteengine":
            engine = bool(d["args"]) and d["args"][0].lower() == "on"
        elif nm == "rewritecond":
            conds.append(d)
        elif nm == "rewriterule":
            if engine:
                seq.append(("rule", d, conds))
            else:
                skip("RewriteRule while RewriteEngine is not On", d["line"])
            conds = []
        elif nm in ("redirect", "redirectpermanent", "redirecttemp", "redirectmatch"):
            seq.append(("alias", d, [])); conds = []
        elif nm in ("rewritemap", "rewriteoptions", "rewritelock"):
            skip(d["raw"].split()[0] + " directive", d["line"]); conds = []
        else:
            conds = []
    u0 = _split_url(url)
    cur, hops, seen = u0, [], set()
    result = None
    for hop in range(1, hop_limit + 2):
        key = _join_url(cur)
        if key in seen:
            result = "loop"; break
        seen.add(key)
        if hop > hop_limit:
            result = "hop_limit"; break
        res = _one_pass(seq, cur, skip)
        if res is None:
            result = "final"; break
        kind, newu, line, raw, status = res
        hops.append({"hop": hop, "from": key, "to": _join_url(newu) if newu else None, "kind": kind, "status": status, "line": line, "rule": raw[:200]})
        if kind in ("forbidden", "gone"):
            result = kind; cur = newu or cur; break
        if newu["host"] != u0["host"]:
            cur = newu; result = "left_site"; break
        cur = newu
    last_to = hops[-1]["to"] if hops else None
    out = {"start": _join_url(u0), "result": result, "final_url": _join_url(cur), "hops": hops[:MAX_FINDINGS],
           "meaning": {"final": "no further rule matched; this is where the request ends up (internal rewrites change what is served, not the address)",
                       "loop": "a URL repeated: this is a redirect loop (browsers show ERR_TOO_MANY_REDIRECTS)", "hop_limit": f"more than {hop_limit} hops without settling",
                       "left_site": "redirected to another host; not followed", "forbidden": "an F rule answers 403", "gone": "a G rule or a 410 Redirect answers 410 Gone"}[result],
           "supported_subset": SIM_SUBSET, "skipped_unsupported": [{"what": k, "lines": v[:10]} for k, v in list(skipped.items())[:MAX_FINDINGS]],
           "note": "Heuristic walk, not an Apache engine. Real behaviour also depends on server config, other .htaccess files and file existence."}
    return out


def _one_pass(seq, u, skip):
    """Walk the ruleset once on URL u. Return None if nothing changes the URL, else (kind, new_url, line, raw, status)."""
    path = u["path"]
    cur = dict(u)
    internal_changed = False
    for kind, d, conds in seq:
        if kind == "alias":
            r = _alias(d, cur, skip)
            if r:
                return r
            continue
        rest, fl = _flags(d["args"])
        if len(rest) != 2:
            skip("malformed RewriteRule", d["line"]); continue
        fn = {k for k, _ in fl}
        unsup = fn & {"c", "s", "n", "p", "t", "h", "co"}
        if unsup:
            skip("RewriteRule flags " + ",".join(sorted(x.upper() for x in unsup)), d["line"]); continue
        vs = _simvars(cur)
        ok, cm, why = _eval_conds(conds, vs) if conds else (True, None, None)
        if why:
            skip(why, d["line"]); continue
        if not ok:
            continue
        pat, sub = rest
        neg = pat.startswith("!")
        try:
            rm = re.search(pat[1:] if neg else pat, cur["path"].lstrip("/"), re.I if "nc" in fn else 0)
        except re.error:
            skip(f"RewriteRule regex {pat!r} not valid in Python re", d["line"]); continue
        if bool(rm) == neg:
            continue
        if "f" in fn:
            return ("forbidden", None, d["line"], d["raw"], 403)
        if "g" in fn:
            return ("gone", None, d["line"], d["raw"], 410)
        if sub == "-":
            if fn & {"l", "end"}:
                break
            continue
        newsub = _expand(sub, None if neg else rm, cm, vs)
        if newsub is None:
            skip(f"RewriteRule substitution uses unsupported variable ({sub[:40]})", d["line"]); continue
        # query handling
        newq = cur["query"]
        base, qm, q = newsub.partition("?")
        if qm:
            newq = (q + "&" + cur["query"]) if ("qsa" in fn and cur["query"] and q) else q
        if "qsd" in fn:
            newq = q if qm else ""
        if re.match(r"^https?://", base, re.I):
            nu = _split_url(base + (("?" + newq) if newq else ""))
            rv = dict(fl).get("r")
            return ("redirect", nu, d["line"], d["raw"], _status(rv) if "r" in fn else 302)
        nu = dict(cur)
        nu["path"] = base if base.startswith("/") else "/" + base
        nu["query"] = newq
        if "r" in fn:
            rv = dict(fl).get("r")
            st = _status(rv)
            if 300 <= st < 400:
                return ("redirect", nu, d["line"], d["raw"], st)
        if nu["path"] != cur["path"] or nu["query"] != cur["query"]:
            cur = nu; internal_changed = True
        if fn & {"end"}:
            break
        if fn & {"l"}:
            break
    if internal_changed:
        return ("internal-rewrite", cur, 0, "(internal rewrite result; per-directory rules run again on the new path)", None)
    return None


def _alias(d, cur, skip):
    nm, a = d["name"], list(d["args"])
    status, gone = {"redirectpermanent": 301, "redirecttemp": 302}.get(nm, 302), False
    if nm in ("redirect", "redirectmatch") and a and (a[0].isdigit() or a[0].lower() in STATUS_WORDS):
        status = _status(a[0]); gone = status == 410; a = a[1:]
    if (gone and not a) or (not gone and len(a) != 2):
        skip("malformed " + d["name"], d["line"]); return None
    src, tgt = a[0], (a[1] if len(a) > 1 else None)
    path = cur["path"]
    if nm == "redirectmatch":
        try:
            m = re.search(src, path)
        except re.error:
            skip("RedirectMatch regex not valid in Python re", d["line"]); return None
        if not m:
            return None
        if gone:
            return ("gone", None, d["line"], d["raw"], 410)
        t = re.sub(r"\$(\d)", lambda x: (m.group(int(x.group(1))) or "") if int(x.group(1)) <= m.re.groups else "", tgt)
    else:
        if not (path == src or path.startswith(src.rstrip("/") + "/") or (src.endswith("/") and path.startswith(src))):
            return None
        if gone:
            return ("gone", None, d["line"], d["raw"], 410)
        t = tgt + path[len(src):] if path.startswith(src) else tgt
    if not (re.match(r"^https?://", t, re.I) or t.startswith("/")):
        skip("Redirect target that is neither absolute URL nor /path", d["line"]); return None
    nu = _apply_target(cur, t, status)
    if nu["query"] == "" and not urlsplit(t).query:
        nu["query"] = cur["query"]  # mod_alias keeps the original query string
    return ("redirect", nu, d["line"], d["raw"], status)


@s.tool("simulate_redirect", "Walk simple RewriteRule/Redirect/RedirectMatch rules in order for a URL and report the final URL, or a redirect loop (or more than 10 hops). Supports only a documented subset; skipped directives are listed. Not an Apache engine.",
        {"url": {"type": "string", "description": "absolute http(s) URL to test, e.g. http://example.com/old"},
         "rules": {"type": "string", "description": ".htaccess rules text (give this OR path)"}, "path": {"type": "string", "description": "file inside MCP_ROOT"}}, ["url"])
def simulate_redirect(url, rules=None, path=None):
    return simulate(_get_text(rules, path), url)


# ---------------------------------------------------------------- php.ini
SIZE_RE = re.compile(r"^\s*(-?\d+)\s*([KMG]?)B?\s*$", re.I)


def _size(v):
    m = SIZE_RE.match(v)
    if not m:
        return None
    return int(m.group(1)) * {"": 1, "k": 1024, "m": 1024 ** 2, "g": 1024 ** 3}[m.group(2).lower()]


def _fmt(n):
    return f"{n // 1024 ** 2}M" if n >= 1024 ** 2 else f"{n}B"


def lint_ini_text(text):
    F, vals, seen = [], {}, {}
    section = ""
    for n, raw in enumerate(text.splitlines(), 1):
        ln = raw.strip()
        if not ln or ln.startswith(";") or ln.startswith("#"):
            continue
        if ln.startswith("["):
            section = ln.strip("[] ").lower(); continue
        if re.match(r"^php_(admin_)?(value|flag)\b", ln, re.I):
            F.append(_f("error", n, "htaccess-syntax", "php_value/php_flag is .htaccess syntax; in php.ini write 'name = value'")); continue
        if "=" not in ln:
            F.append(_f("warn", n, "syntax", f"line is not 'name = value': {ln[:50]!r}")); continue
        k, _, v = ln.partition("=")
        k, v = k.strip().lower(), re.sub(r"\s;.*$", "", v.strip()).strip().strip('"\'')
        if k in seen and section in ("", "php"):
            F.append(_f("warn", n, "duplicate", f"{k} is set again (first on line {seen[k]}); the later value wins"))
        seen.setdefault(k, n)
        vals[k] = (v, n)
        if k in DEPRECATED_INI:
            F.append(_f("warn", n, "deprecated", f"{k}: {DEPRECATED_INI[k]}; remove it (check the PHP manual for your version)"))
    def get(k):
        return vals.get(k)
    mem = get("memory_limit")
    memb = None
    if mem:
        if mem[0] == "-1":
            F.append(_f("warn", mem[1], "memory-unlimited", "memory_limit = -1 removes the limit; one runaway script can exhaust the server"))
        else:
            memb = _size(mem[0])
            if memb is None:
                F.append(_f("error", mem[1], "bad-size", f"memory_limit {mem[0]!r} is not a size such as 128M"))
            elif memb < 64 * 1024 ** 2:
                F.append(_f("info", mem[1], "memory-low", f"memory_limit {mem[0]} is low for most CMSs (WordPress recommends 128M+)"))
            elif memb > 1024 ** 3:
                F.append(_f("warn", mem[1], "memory-high", f"memory_limit {mem[0]} is very high; per-request memory multiplies by concurrent PHP workers"))
    up, post = get("upload_max_filesize"), get("post_max_size")
    upb = postb = None
    if up:
        upb = _size(up[0])
        if upb is None:
            F.append(_f("error", up[1], "bad-size", f"upload_max_filesize {up[0]!r} is not a size such as 64M"))
    if post:
        postb = _size(post[0])
        if postb is None:
            F.append(_f("error", post[1], "bad-size", f"post_max_size {post[0]!r} is not a size such as 64M"))
    if upb is not None and postb is not None and postb != 0 and upb > postb:
        F.append(_f("error", up[1], "upload-vs-post", f"upload_max_filesize ({up[0]}) is larger than post_max_size ({post[0]}); uploads above post_max_size fail. Keep upload_max_filesize <= post_max_size"))
    if postb and memb and memb > 0 and postb > memb:
        F.append(_f("warn", post[1], "post-vs-memory", f"post_max_size ({post[0]}) is larger than memory_limit ({mem[0]}); the usual guidance is memory_limit >= post_max_size >= upload_max_filesize"))
    de = get("display_errors")
    if de and de[0].lower() in ("on", "1", "true", "yes", "stdout", "stderr"):
        F.append(_f("warn", de[1], "display-errors", "display_errors is On: fine for development, but in production it leaks paths and code to visitors. Use Off and log_errors = On"))
    et = get("max_execution_time")
    if et:
        if et[0] == "0":
            F.append(_f("warn", et[1], "exec-unlimited", "max_execution_time = 0 means no time limit; runaway scripts hold a worker forever (CLI is 0 by default, web should not be)"))
        elif et[0].lstrip("-").isdigit() and int(et[0]) > 300:
            F.append(_f("info", et[1], "exec-long", f"max_execution_time {et[0]}s is long for web requests; use a queue/cron for long jobs"))
        elif not et[0].lstrip("-").isdigit():
            F.append(_f("error", et[1], "bad-number", f"max_execution_time {et[0]!r} is not a number of seconds"))
    for k, why in (("allow_url_include", "allows remote code inclusion; keep Off"), ("expose_php", "adds an X-Powered-By header that reveals the PHP version; set Off")):
        v = get(k)
        if v and v[0].lower() in ("on", "1", "true", "yes"):
            F.append(_f("warn" if k == "allow_url_include" else "info", v[1], k.replace("_", "-"), f"{k} is On: {why}"))
    return F, len(vals)


@s.tool("lint_php_ini", "Basic heuristic check of php.ini text (or a file under MCP_ROOT): memory_limit, upload_max_filesize vs post_max_size vs memory_limit ordering, display_errors On, max_execution_time 0, deprecated directives, duplicates. Not PHP itself; deprecation depends on your PHP version.",
        {"text": {"type": "string", "description": "php.ini contents (give this OR path)"}, "path": {"type": "string", "description": "file inside MCP_ROOT"}})
def lint_php_ini(text=None, path=None):
    F, n = lint_ini_text(_get_text(text, path))
    return _result(F, n, {"note": "Heuristic php.ini checker, not PHP: check the official PHP manual for your version before changing production settings."})


if __name__ == "__main__":
    s.run()
