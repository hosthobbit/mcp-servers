#!/usr/bin/env python3
"""MCP server: GET-only exposure checks (user list, xmlrpc, leftover files) for ONE WordPress site you own or have permission to test."""
import json, os, re, sys
from urllib.parse import urlparse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _http

# ONLY use this on a site you own or have the owner's written permission to test. It sends a handful of plain GET
# requests (about 10 for the summary), at most one per second through _http, with a clear User-Agent. It never logs
# in, never guesses passwords, never sends POST, and never fetches anything beyond the fixed paths below.
# Limits: a 200 can be a soft-404 page, so every file result says whether the body "looks like the real thing"
# (signature match) rather than just the status code; a CDN/WAF may block or hide paths; checking xmlrpc.php with GET
# cannot tell whether risky methods (system.multicall) are enabled. At most 200 characters of a response body are
# ever returned, and none at all for files that may hold secrets. These are leads to fix, not proof of a breach.
s = Server("wp-exposure-check", "0.1.0")
MAX_BODY = 64 * 1024
SNIP = 200
PERMISSION = "Only run this against a site you own or have permission to test."
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "ok": 5}

# path, label, severity if real, regex signature of the genuine thing, may_hold_secrets
FILES = [
    ("/wp-config.php.bak", "wp-config backup", "critical", r"DB_NAME|DB_PASSWORD|<\?php", True),
    ("/.git/HEAD", "exposed .git folder", "critical", r"^ref:\s*refs/|^[0-9a-f]{40}\s*$", False),
    ("/wp-content/debug.log", "WordPress debug log", "high", r"PHP (Notice|Warning|Fatal|Deprecated)|\[\d{2}-\w{3}-\d{4} \d{2}:\d{2}:\d{2}", True),
    ("/wp-content/uploads/", "directory listing of uploads", "medium", r"<title>\s*Index of|<h1>\s*Index of", False),
    ("/readme.html", "readme.html (reveals WordPress version)", "low", r"WordPress", False),
    ("/license.txt", "license.txt (confirms WordPress)", "info", r"WordPress", False),
]


def base_url(site):
    if not isinstance(site, str) or not site.strip():
        raise ValueError("site is required, e.g. https://example.com")
    u = site.strip()
    if "://" not in u:
        u = "https://" + u
    p = urlparse(u)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("site must be an http(s) address such as https://example.com")
    if p.username or p.password:
        raise ValueError("do not put credentials in the address")
    return f"{p.scheme}://{p.netloc}"


def _fetch(url):
    try:
        status, headers, body = _http.get(url, max_bytes=MAX_BODY, timeout=15)
    except OSError as e:  # connection failure, timeout; ValueError (blocked URL) propagates
        return {"status": None, "error": f"{type(e).__name__}: {str(e)[:100]}", "body": ""}
    return {"status": status, "headers": headers, "body": body.decode("utf-8", "replace")}


def users_from(body):
    try:
        j = json.loads(body)
    except ValueError:
        return None
    if not isinstance(j, list) or not j or not all(isinstance(x, dict) for x in j):
        return None
    return [{"id": x.get("id"), "slug": str(x.get("slug"))[:40], "name": str(x.get("name"))[:40]} for x in j if "slug" in x][:10]


def check_rest_users(site):
    base = base_url(site)
    tried = []
    for path in ("/wp-json/wp/v2/users?per_page=10", "/?rest_route=/wp/v2/users&per_page=10"):
        r = _fetch(base + path)
        tried.append({"path": path, "status": r["status"]})
        if r["status"] == 200:
            u = users_from(r["body"])
            if u:
                return {"site": base, "check": "rest_users", "exposed": True, "severity": "medium", "usernames_visible": len(u), "users": u, "tried": tried,
                        "advice": "Usernames make password guessing easier. Restrict /wp/v2/users to logged-in users (security plugin or a small filter) and use strong passwords plus 2FA.",
                        "notes": [PERMISSION]}
            if r["body"].strip()[:1] == "[":
                return {"site": base, "check": "rest_users", "exposed": False, "severity": "ok", "tried": tried, "message": "Endpoint answers but lists no users.", "notes": [PERMISSION]}
        if r["status"] in (401, 403):
            return {"site": base, "check": "rest_users", "exposed": False, "severity": "ok", "tried": tried, "message": "User list is restricted (401/403).", "notes": [PERMISSION]}
    ok = any(t["status"] is not None for t in tried)
    return {"site": base, "check": "rest_users", "exposed": False, "severity": "ok" if ok else "info", "tried": tried,
            "message": "No user list found via REST." if ok else "Site did not answer; result unknown.", "notes": [PERMISSION]}


def check_xmlrpc(site):
    base = base_url(site)
    r = _fetch(base + "/xmlrpc.php")
    res = {"site": base, "check": "xmlrpc", "status": r["status"], "notes": [PERMISSION, "GET only: cannot tell if system.multicall or pingback methods are enabled (that would need a POST, which this tool never sends)."]}
    if r["status"] is None:
        return {**res, "responds": None, "severity": "info", "message": r.get("error")}
    real = "XML-RPC server accepts POST requests only" in r["body"] or "<methodResponse" in r["body"]
    res["responds"] = bool(real)
    if real:
        res.update(severity="medium", message="xmlrpc.php is present and answering. If you do not use the mobile app, Jetpack or remote publishing, block it (it is a common brute-force and pingback-abuse target).")
    else:
        res.update(severity="ok", message=f"No genuine xmlrpc.php response (status {r['status']}).")
    return res


def _looks_real(path, sig, body, status):
    return status == 200 and bool(re.search(sig, body[:MAX_BODY], re.M | re.I))


def check_exposed_files(site):
    base = base_url(site)
    out = []
    for path, label, sev, sig, secret in FILES:
        r = _fetch(base + path)
        st = r["status"]
        item = {"path": path, "label": label, "status": st}
        if st is None:
            item.update(looks_real=None, severity="info", message=r.get("error"))
        else:
            real = _looks_real(path, sig, r["body"], st)
            item["looks_real"] = real
            item["severity"] = sev if real else "ok"
            if st == 200 and not real:
                item["message"] = "Status 200 but the body does not look like the real file (probably a soft-404 or blocked page)."
            elif real:
                item["message"] = f"Looks like the real thing and is publicly readable: {label}."
                if path == "/.git/HEAD" and not secret:  # a ref line, no secrets
                    item["snippet"] = " ".join(r["body"][:SNIP].split())[:SNIP]
        out.append(item)
    exposed = [i for i in out if i.get("looks_real")]
    return {"site": base, "check": "exposed_files", "exposed_count": len(exposed), "files": out, "notes": [PERMISSION, "A 200 is not proof by itself; looks_real compares the body to a signature of the genuine file. No body text is returned for files that could contain secrets."]}


ADVICE = {
    "wp-config backup": "Delete the backup from the web root now and change the database password and salts, since they may have been read.",
    "exposed .git folder": "Block /.git (web server rule) or remove it from the web root; assume source and any committed secrets could be fetched.",
    "WordPress debug log": "Delete or move debug.log, set WP_DEBUG_LOG to a path outside the web root and turn debugging off on live sites.",
    "directory listing of uploads": "Turn off directory indexes (Options -Indexes) or add an index.php/index.html.",
}


def summarise(site, results):
    items = []
    for r in results:
        if isinstance(r, dict) and r.get("check") == "rest_users" and r.get("exposed"):
            items.append((r["severity"], "REST API lists usernames", r["advice"]))
        elif isinstance(r, dict) and r.get("check") == "xmlrpc" and r.get("responds"):
            items.append((r["severity"], "xmlrpc.php is reachable", "Block it unless you need it."))
        elif isinstance(r, dict) and r.get("check") == "exposed_files":
            for f in r["files"]:
                if f.get("looks_real"):
                    items.append((f["severity"], f["label"], ADVICE.get(f["label"], "Remove or block this file to avoid revealing the WordPress version.")))
    items.sort(key=lambda x: SEV_ORDER.get(x[0], 9))
    return [{"priority": i + 1, "severity": a, "finding": b, "advice": c} for i, (a, b, c) in enumerate(items)]


@s.tool("check_rest_users", "For ONE site you own or have permission to test: GET /wp-json/wp/v2/users (and the ?rest_route= form) to see whether usernames are publicly listed. GET only, 1 request/second. Returns at most 10 slugs. Never logs in.",
        {"site": {"type": "string", "description": "https://example.com (a site you own or have permission to test)"}}, ["site"])
def _t_users(site):
    return check_rest_users(site)


@s.tool("check_xmlrpc", "For ONE site you own or have permission to test: GET /xmlrpc.php to see whether it answers. GET only, never POST, so it cannot test which methods are enabled.",
        {"site": {"type": "string", "description": "https://example.com (a site you own or have permission to test)"}}, ["site"])
def _t_xmlrpc(site):
    return check_xmlrpc(site)


@s.tool("check_exposed_files", "For ONE site you own or have permission to test: GET readme.html, license.txt, wp-content/debug.log, wp-config.php.bak, .git/HEAD and the /wp-content/uploads/ directory listing. Reports status code and whether the body looks like the real thing (a 200 can be a soft-404). Never returns more than 200 characters of any body, and none for possible secrets.",
        {"site": {"type": "string", "description": "https://example.com (a site you own or have permission to test)"}}, ["site"])
def _t_files(site):
    return check_exposed_files(site)


@s.tool("summary", "For ONE site you own or have permission to test: run all checks (about 10 GET requests, 1 per second, no POST, no logins) and return a prioritised list of what to fix. Findings are leads, not proof of compromise.",
        {"site": {"type": "string", "description": "https://example.com (a site you own or have permission to test)"}}, ["site"])
def summary(site):
    base = base_url(site)
    results, errors = [], []
    for fn in (check_rest_users, check_xmlrpc, check_exposed_files):
        try:
            results.append(fn(base))
        except ValueError as e:
            errors.append(str(e))
    if not results:
        raise ValueError(errors[0])
    pri = summarise(base, results)
    return {"site": base, "finding_count": len(pri), "prioritised": pri, "details": results, "errors": errors,
            "notes": [PERMISSION, "Passive GET checks only; clean here does not mean secure. A CDN or WAF may hide paths."]}


if __name__ == "__main__":
    s.run()
