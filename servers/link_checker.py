#!/usr/bin/env python3
"""MCP server: extract links from a page and check them for broken, redirected and slow responses (bounded, polite)."""
import os, sys, time, threading, urllib.error, urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin, urlparse, urldefrag
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _http
from html_meta_extract import parse, get_html

# Limits: at most 50 links per call, 4 worker threads, 8 s timeout, HEAD first with GET fallback (body never read).
# Same-host only by default. Cannot see links built by JavaScript. Some sites block bots (403/429): reported as such,
# not necessarily broken. Redirects are followed manually (max 5 hops), every hop passes _http.check_url (SSRF guard).
MAX_LINKS = 50
WORKERS = 4
TIMEOUT = 8
SLOW_SECONDS = 3.0
MAX_HOPS = 5
s = Server("link-checker", "0.1.0")
SKIP_SCHEMES = ("mailto:", "tel:", "javascript:", "data:", "sms:", "whatsapp:", "ftp:")


class _Stop(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None


_opener = urllib.request.build_opener(_Stop)


def _once(url, method):
    _http.check_url(url)
    req = urllib.request.Request(url, method=method, headers={"User-Agent": _http.UA})
    try:
        with _opener.open(req, timeout=TIMEOUT) as r:
            return r.status, r.headers.get("Location")
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Location") if e.headers else None


def probe(url):
    """Return dict(status, final_url, hops, error). Tests replace this function."""
    cur, hops = url, 0
    while True:
        try:
            st, loc = _once(cur, "HEAD")
            if st in (400, 403, 405, 501):
                st2, loc2 = _once(cur, "GET")
                st, loc = st2, loc2
        except ValueError as e:
            return {"status": None, "final_url": cur, "hops": hops, "error": f"blocked: {e}"}
        except Exception as e:
            return {"status": None, "final_url": cur, "hops": hops, "error": f"{type(e).__name__}: {str(e)[:100]}"}
        if st in (301, 302, 303, 307, 308) and loc:
            hops += 1
            if hops > MAX_HOPS:
                return {"status": st, "final_url": cur, "hops": hops, "error": "too many redirects"}
            cur = urljoin(cur, loc)
            continue
        return {"status": st, "final_url": cur, "hops": hops, "error": None}


def classify(url, res, elapsed):
    st = res["status"]
    flags = []
    if res["error"]:
        state = "broken"
    elif st is None or st >= 400:
        state = "broken"
        if st in (401, 403, 429, 999):
            state = "blocked"; flags.append("server refused the checker (may work in a browser)")
    elif res["hops"]:
        state = "redirected"
    else:
        state = "ok"
    if elapsed > SLOW_SECONDS:
        flags.append(f"slow ({elapsed:.1f}s)")
    out = {"url": url, "state": state, "status": st, "seconds": round(elapsed, 2)}
    if res["hops"]:
        out["redirects_to"] = res["final_url"]; out["hops"] = res["hops"]
    if res["error"]:
        out["error"] = res["error"]
    if flags:
        out["flags"] = flags
    return out


def _one(url):
    t = time.time()
    return classify(url, probe(url), time.time() - t)


def norm_host(u):
    h = (urlparse(u).hostname or "").lower()
    return h[4:] if h.startswith("www.") else h


def collect(html, base_url, include_external=False):
    """Return (links, skipped_counts). links: list of {url, text, rel, internal}."""
    p = parse(html)
    seen, links, skipped = set(), [], {"non_http": 0, "fragment_only": 0, "unresolvable_relative": 0, "external_excluded": 0}
    base_host = norm_host(base_url) if base_url else None
    for a in p.anchors:
        href = (a["href"] or "").strip()
        if not href or href.lower().startswith(SKIP_SCHEMES):
            skipped["non_http"] += 1; continue
        if href.startswith("#"):
            skipped["fragment_only"] += 1; continue
        if base_url:
            full = urljoin(base_url, href)
        elif urlparse(href).scheme in ("http", "https") or href.startswith("//"):
            full = href if not href.startswith("//") else "https:" + href
        else:
            skipped["unresolvable_relative"] += 1; continue
        full = urldefrag(full)[0]
        pu = urlparse(full)
        if pu.hostname and pu.hostname != pu.netloc.split('@')[-1].split(':')[0]:
            full = full.replace(pu.netloc, pu.netloc.lower(), 1)
        if urlparse(full).scheme not in ("http", "https"):
            skipped["non_http"] += 1; continue
        internal = (norm_host(full) == base_host) if base_host else None
        if internal is False and not include_external:
            skipped["external_excluded"] += 1; continue
        if full in seen:
            continue
        seen.add(full)
        links.append({"url": full, "text": " ".join("".join(a["text"]).split())[:60], "rel": a["rel"] or None, "internal": internal})
    return links, skipped


def run_checks(urls):
    with ThreadPoolExecutor(max_workers=WORKERS) as ex:
        return list(ex.map(_one, urls))


def summarise(results):
    c = {}
    for r in results:
        c[r["state"]] = c.get(r["state"], 0) + 1
    return {"counts": c, "slow": sum(1 for r in results if any("slow" in f for f in r.get("flags", [])))}


def _limit(n):
    if n is None:
        return MAX_LINKS
    if not isinstance(n, int) or n < 1:
        raise ValueError("limit must be a positive integer")
    return min(n, MAX_LINKS)


@s.tool("extract_links", "List the links in a page (html and/or url), resolved against the page URL, de-duplicated. No network requests to the links. Same-host only unless include_external is true.",
        {"html": {"type": "string"}, "url": {"type": "string", "description": "Page URL (fetched if html is absent; base for relative links)"},
         "include_external": {"type": "boolean"}, "limit": {"type": "integer", "description": "max links returned (default and max 50)"}})
def extract_links(html=None, url=None, include_external=False, limit=None):
    h, u, _, _ = get_html(url, html)
    links, skipped = collect(h, u, include_external)
    n = _limit(limit)
    return {"base": u, "found": len(links), "links": links[:n], "truncated": len(links) > n, "skipped": skipped}


@s.tool("check_links", "Check a list of http(s) URLs (max 50) with HEAD then GET fallback; reports ok / redirected / broken / blocked and slow responses. Read-only requests, 4 at a time.",
        {"urls": {"type": "array", "items": {"type": "string"}}}, ["urls"])
def check_links(urls):
    if not isinstance(urls, list) or not urls:
        raise ValueError("urls must be a non-empty list")
    clean = []
    for u in urls:
        if not isinstance(u, str) or urlparse(u).scheme not in ("http", "https") or not urlparse(u).hostname:
            raise ValueError(f"not an http(s) URL: {str(u)[:80]}")
        if u not in clean:
            clean.append(u)
    if len(clean) > MAX_LINKS:
        raise ValueError(f"too many URLs ({len(clean)}); limit is {MAX_LINKS} per call")
    res = run_checks(clean)
    return {**summarise(res), "results": res}


@s.tool("check_page", "Extract a page's links (from url, or from html plus the page url as base) and check them (max 50, same-host by default). Reports broken, redirected and slow links first. Passive: only HEAD/GET of the links themselves.",
        {"url": {"type": "string"}, "html": {"type": "string", "description": "Optional: use this HTML instead of fetching url (url still needed as base)"},
         "include_external": {"type": "boolean"}, "limit": {"type": "integer", "description": "max links to check (default and max 50)"}}, ["url"])
def check_page(url, html=None, include_external=False, limit=None):
    h, u, _, _ = get_html(url, html)
    links, skipped = collect(h, u, include_external)
    n = _limit(limit)
    chosen = [l["url"] for l in links[:n]]
    res = run_checks(chosen)
    order = {"broken": 0, "blocked": 1, "redirected": 2, "ok": 3}
    res.sort(key=lambda r: (order.get(r["state"], 9), "flags" not in r))
    return {"page": u, "links_found": len(links), "links_checked": len(chosen), "truncated": len(links) > n,
            **summarise(res), "results": res, "skipped": skipped}


if __name__ == "__main__":
    s.run()
