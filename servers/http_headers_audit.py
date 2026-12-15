#!/usr/bin/env python3
"""MCP server: audit a URL's redirect chain and HTTP response headers (security headers, cookies, disclosure, compression, caching).

Limits: grades only the response headers of one GET to the final URL (the body is not read). It does not run scripts, read
<meta> CSP, judge CORS, test TLS, or find vulnerabilities; the grade is a checklist score, not a security rating. Each redirect hop
is checked with the same private/loopback rule as _http.check_url (MCP_ALLOW_PRIVATE=1 lifts it). Max 8 redirects, 10 s timeout.
For sites you own.
"""
import os, re, sys, urllib.error, urllib.parse, urllib.request
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _http

s = Server("http-headers-audit", "0.1.0")
MAX_REDIRECTS = 8
TIMEOUT = 10
GOOD_REFERRER = {"no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin", "origin", "origin-when-cross-origin", "no-referrer-when-downgrade"}
BEST_REFERRER = {"no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"}
COMPRESSIBLE = re.compile(r"text/|json|xml|javascript|svg", re.I)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


def _norm(headers):
    """Return {lowercase-name: str} plus list of Set-Cookie lines. Accepts str values or lists."""
    out, cookies = {}, []
    for k, v in (headers or {}).items():
        k = str(k).strip().lower()
        vals = v if isinstance(v, (list, tuple)) else [v]
        vals = [str(x).strip() for x in vals]
        if k == "set-cookie":
            for x in vals:
                cookies += [c for c in re.split(r"\n", x) if c.strip()]
        else:
            out[k] = ", ".join(vals)
    return out, cookies


def parse_raw_headers(raw):
    d = {}
    for line in raw.splitlines():
        if ":" in line and not line.upper().startswith("HTTP/"):
            k, v = line.split(":", 1)
            k = k.strip()
            if k.lower() == "set-cookie":
                d.setdefault(k, []).append(v.strip())
            elif k:
                d[k] = (d[k] + ", " if k in d else "") + v.strip()
    return d


def parse_cookie(line):
    parts = [p.strip() for p in line.split(";")]
    name = parts[0].split("=", 1)[0].strip()
    attrs = {}
    for p in parts[1:]:
        k, _, v = p.partition("=")
        attrs[k.strip().lower()] = v.strip()
    return name, attrs


def _chk(name, status, points, maximum, detail):
    return {"check": name, "status": status, "points": points, "max": maximum, "detail": detail}


def grade_headers(headers, is_https=True):
    h, cookie_lines = _norm(headers)
    checks = []
    csp = h.get("content-security-policy", "")
    # HSTS
    v = h.get("strict-transport-security")
    if not is_https:
        checks.append(_chk("HSTS", "n/a", 0, 0, "page is served over http; HSTS only applies on https"))
    elif not v:
        checks.append(_chk("HSTS", "missing", 0, 20, "add Strict-Transport-Security: max-age=31536000; includeSubDomains"))
    else:
        m = re.search(r"max-age=(\d+)", v, re.I)
        age = int(m.group(1)) if m else 0
        if age == 0:
            checks.append(_chk("HSTS", "fail", 0, 20, "max-age is 0 or missing, which switches HSTS off"))
        elif age < 15552000:
            checks.append(_chk("HSTS", "warn", 12, 20, f"max-age {age}s is under 180 days; use at least 31536000"))
        else:
            sub = "includesubdomains" in v.lower()
            checks.append(_chk("HSTS", "pass", 20 if sub else 17, 20, f"max-age {age}s" + ("" if sub else "; consider includeSubDomains once all subdomains are https")))
    # CSP
    if not csp:
        checks.append(_chk("Content-Security-Policy", "missing", 0, 25, "no CSP: injected scripts are not restricted"))
    else:
        directives = {d.strip().split()[0].lower(): d.strip().split()[1:] for d in csp.split(";") if d.strip()}
        script = directives.get("script-src", directives.get("default-src", []))
        problems = []
        if "'unsafe-inline'" in script and not any(x.startswith(("'nonce-", "'sha")) for x in script):
            problems.append("script-src allows 'unsafe-inline'")
        if "'unsafe-eval'" in script:
            problems.append("script-src allows 'unsafe-eval'")
        if "*" in script or "data:" in script or "http:" in script:
            problems.append("script-src allows a wildcard or data:/http: sources")
        if "script-src" not in directives and "default-src" not in directives:
            problems.append("no script-src or default-src")
        if "object-src" not in directives and "default-src" not in directives:
            problems.append("no object-src (set 'none')")
        if csp and h.get("content-security-policy-report-only") is None and not problems:
            checks.append(_chk("Content-Security-Policy", "pass", 25, 25, "restrictive policy"))
        else:
            checks.append(_chk("Content-Security-Policy", "warn" if len(problems) < 3 else "fail", max(0, 25 - 8 * len(problems)), 25, "; ".join(problems) or "ok"))
    # Clickjacking
    xfo = h.get("x-frame-options", "").upper()
    fa = re.search(r"frame-ancestors\s+([^;]+)", csp, re.I)
    if fa:
        checks.append(_chk("X-Frame-Options", "pass", 10, 10, "covered by CSP frame-ancestors " + fa.group(1).strip()[:60]))
    elif xfo in ("DENY", "SAMEORIGIN"):
        checks.append(_chk("X-Frame-Options", "pass", 10, 10, xfo))
    elif xfo:
        checks.append(_chk("X-Frame-Options", "warn", 4, 10, f"{xfo[:40]!r} is not DENY or SAMEORIGIN (ALLOW-FROM is obsolete)"))
    else:
        checks.append(_chk("X-Frame-Options", "missing", 0, 10, "add X-Frame-Options: SAMEORIGIN or CSP frame-ancestors"))
    # nosniff
    x = h.get("x-content-type-options", "").lower()
    checks.append(_chk("X-Content-Type-Options", "pass", 10, 10, "nosniff") if x == "nosniff" else
                  _chk("X-Content-Type-Options", "warn" if x else "missing", 0, 10, "set X-Content-Type-Options: nosniff"))
    # Referrer
    rp = h.get("referrer-policy", "").lower()
    toks = [t.strip() for t in rp.split(",") if t.strip()]
    last = toks[-1] if toks else ""
    if not rp:
        checks.append(_chk("Referrer-Policy", "missing", 0, 10, "add Referrer-Policy: strict-origin-when-cross-origin"))
    elif last in BEST_REFERRER:
        checks.append(_chk("Referrer-Policy", "pass", 10, 10, last))
    elif last in GOOD_REFERRER:
        checks.append(_chk("Referrer-Policy", "warn", 6, 10, f"{last} leaks more than needed"))
    else:
        checks.append(_chk("Referrer-Policy", "fail", 0, 10, f"{last[:40]!r} leaks full URLs or is not a valid value"))
    # Permissions-Policy
    pp = h.get("permissions-policy") or h.get("feature-policy")
    if h.get("permissions-policy"):
        checks.append(_chk("Permissions-Policy", "pass", 10, 10, "present"))
    elif pp:
        checks.append(_chk("Permissions-Policy", "warn", 5, 10, "only the old Feature-Policy header is set"))
    else:
        checks.append(_chk("Permissions-Policy", "missing", 0, 10, "add e.g. Permissions-Policy: camera=(), microphone=(), geolocation=()"))
    # Cookies
    cookies = []
    for line in cookie_lines:
        name, a = parse_cookie(line)
        issues = []
        if is_https and "secure" not in a:
            issues.append("missing Secure")
        if "httponly" not in a:
            issues.append("missing HttpOnly")
        ss = a.get("samesite", "").lower()
        if not ss:
            issues.append("missing SameSite")
        elif ss == "none" and "secure" not in a:
            issues.append("SameSite=None requires Secure")
        if name.startswith("__Host-") and ("secure" not in a or a.get("path") != "/" or "domain" in a):
            issues.append("__Host- prefix rules broken")
        if name.startswith("__Secure-") and "secure" not in a:
            issues.append("__Secure- prefix needs Secure")
        cookies.append({"name": name, "secure": "secure" in a, "httponly": "httponly" in a, "samesite": a.get("samesite") or None, "issues": issues})
    if cookies:
        bad = sum(1 for c in cookies if any(i != "missing HttpOnly" for i in c["issues"]))
        soft = sum(1 for c in cookies if c["issues"]) - bad
        pts = max(0, 15 - 5 * bad - 2 * soft)
        checks.append(_chk("Cookies", "pass" if not bad and not soft else ("warn" if pts >= 8 else "fail"), pts, 15,
                           f"{len(cookies)} cookie(s); {bad} with security flag problems, {soft} without HttpOnly"))
    # Disclosure
    disc = []
    sv = h.get("server", "")
    if re.search(r"\d+\.\d+", sv) or re.search(r"/\d", sv):
        disc.append(f"Server reveals version: {sv[:60]}")
    for k in ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"):
        if k in h:
            disc.append(f"{k}: {h[k][:60]}")
    checks.append(_chk("Information disclosure", "pass" if not disc else "warn", 5 if not disc else 0, 5, "; ".join(disc) or "no version banners seen"))
    earned, maximum = sum(c["points"] for c in checks), sum(c["max"] for c in checks)
    pct = round(100 * earned / maximum) if maximum else 0
    grade = "A+" if pct >= 95 else "A" if pct >= 85 else "B" if pct >= 70 else "C" if pct >= 55 else "D" if pct >= 40 else "F"
    ce = h.get("content-encoding", "").lower()
    ctype = h.get("content-type", "")
    comp = {"content_encoding": ce or None, "content_type": ctype or None,
            "note": ("compressed with " + ce) if ce else ("not compressed" + (" (compressible type: enable gzip/br)" if COMPRESSIBLE.search(ctype) else "")) if ctype else "no content-type to judge"}
    cc = h.get("cache-control", "")
    cache = {"cache_control": cc or None, "etag": "etag" in h, "last_modified": "last-modified" in h, "expires": h.get("expires"), "vary": h.get("vary")}
    notes = []
    if not cc and "expires" not in h:
        notes.append("no Cache-Control or Expires: caches will guess")
    if "no-store" in cc.lower():
        notes.append("no-store: never cached (right for private pages, costly for static assets)")
    m = re.search(r"max-age=(\d+)", cc)
    if m and int(m.group(1)) == 0 and "no-store" not in cc.lower():
        notes.append("max-age=0 forces revalidation each time")
    if "etag" not in h and "last-modified" not in h:
        notes.append("no ETag or Last-Modified: no conditional requests")
    cache["notes"] = notes
    return {"grade": grade, "score_percent": pct, "points": f"{earned}/{maximum}", "checks": checks, "cookies": cookies, "compression": comp, "caching": cache,
            "note": "Checklist score for response headers only; not a vulnerability scan."}


def audit_url(url, fetch=None):
    p = urllib.parse.urlparse(url.strip() if isinstance(url, str) else "")
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("url must be an http(s) URL")
    fetch = fetch or _fetch_one
    chain, seen, cur = [], set(), url.strip()
    while True:
        status, hdrs = fetch(cur)
        loc = hdrs.get("location") if isinstance(hdrs, dict) else None
        chain.append({"url": cur, "status": status, "location": loc})
        if status in (301, 302, 303, 307, 308) and loc:
            nxt = urllib.parse.urljoin(cur, loc)
            if nxt in seen or nxt == cur:
                raise ValueError(f"redirect loop at {nxt}")
            seen.add(cur)
            if len(chain) > MAX_REDIRECTS:
                raise ValueError(f"more than {MAX_REDIRECTS} redirects")
            cur = nxt
            continue
        break
    notes = []
    if any(c["url"].startswith("https:") for c in chain) and cur.startswith("http:"):
        notes.append("redirect chain downgrades from https to http")
    if chain[0]["url"].startswith("http:") and len(chain) > 1 and chain[1]["url"].startswith("https:"):
        notes.append("http redirects to https (good)")
    elif chain[0]["url"].startswith("http:") and cur.startswith("http:"):
        notes.append("site is served over plain http with no redirect to https")
    if len(chain) > 3:
        notes.append(f"{len(chain) - 1} redirects before the final page; each costs a round trip")
    if any(c["status"] in (301, 302, 307, 308) and urllib.parse.urlparse(c["url"]).hostname != urllib.parse.urlparse(cur).hostname for c in chain[:-1]):
        notes.append("redirects change host name")
    return {"final_url": cur, "status": chain[-1]["status"], "redirect_chain": chain, "notes": notes, **grade_headers(hdrs, cur.startswith("https:"))}


def _fetch_one(url):
    _http.check_url(url)
    req = urllib.request.Request(url, headers={"User-Agent": _http.UA, "Accept": "*/*", "Accept-Encoding": "gzip, deflate, br"})
    op = urllib.request.build_opener(_NoRedirect)
    try:
        r = op.open(req, timeout=TIMEOUT)
    except urllib.error.HTTPError as e:
        r = e
    except urllib.error.URLError as e:
        raise ValueError(f"cannot fetch {url}: {e.reason}")
    except OSError as e:
        raise ValueError(f"cannot fetch {url}: {e}")
    try:
        hd = {}
        for k in r.headers.keys():
            kl = k.lower()
            hd[kl] = r.headers.get_all(k) if kl == "set-cookie" else r.headers.get(k)
        return r.status if hasattr(r, "status") else r.code, hd
    finally:
        r.close()


@s.tool("audit", "Fetch a URL following redirects manually (each hop checked against the private-address rule) and report the redirect chain, a graded security-header checklist, cookie flags, server disclosure, compression and caching. Own sites only.",
        {"url": {"type": "string", "description": "http(s) URL"}}, ["url"])
def audit(url):
    return audit_url(url)


@s.tool("grade_headers", "Grade pasted response headers offline (no network). Give an object of header names to values, or raw 'Name: value' lines; repeat Set-Cookie as a list.",
        {"headers": {"type": "object", "description": "header name -> value (Set-Cookie may be a list)"},
         "raw": {"type": "string", "description": "alternative: raw header lines copied from curl -I or dev tools"},
         "https": {"type": "boolean", "description": "whether the page was served over https (default true)"}})
def grade_tool(headers=None, raw=None, https=True):
    if raw:
        headers = parse_raw_headers(raw[:20000])
    if not isinstance(headers, dict) or not headers:
        raise ValueError("provide headers (object) or raw (text) with at least one header")
    return grade_headers(headers, bool(https))


if __name__ == "__main__":
    s.run()
