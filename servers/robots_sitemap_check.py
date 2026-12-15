#!/usr/bin/env python3
"""MCP server: fetch and check robots.txt (groups, can_fetch, sitemaps) and validate sitemap XML (counts, lastmod, limits, index files).

Limits: robots.txt rules follow RFC 9309 (longest match wins, Allow wins ties, * and $ wildcards) but search engines differ in
details. Fetches are capped at 2 MB by the shared HTTP helper, so a sitemap larger than that is only partly counted (the 50 MB
and 50,000-URL limits are then judged from what was read and the Content-Length header). Gzipped sitemaps are inflated up to
10 MB. DOCTYPE/ENTITY XML is refused. Private/loopback hosts are refused (MCP_ALLOW_PRIVATE=1 lifts it). For sites you own.
"""
import gzip, os, re, sys, urllib.parse, zlib
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _http

s = Server("robots-sitemap-check", "0.1.0")
MAX_URLS = 50000                 # sitemaps.org protocol: https://www.sitemaps.org/protocol.html (checked 2026-12)
MAX_SITEMAP_BYTES = 52428800     # 50 MB uncompressed, same source
MAX_ROBOTS_BYTES = 524288        # 500 KiB parsed by Google: https://developers.google.com/search/docs/crawling-indexing/robots/robots_txt
INFLATE_CAP = 10 * 1024 * 1024
LASTMOD = re.compile(r"^\d{4}(-\d{2}(-\d{2}(T\d{2}:\d{2}(:\d{2}(\.\d+)?)?(Z|[+-]\d{2}:\d{2}))?)?)?$")
CHANGEFREQ = {"always", "hourly", "daily", "weekly", "monthly", "yearly", "never"}
KNOWN = {"user-agent", "allow", "disallow", "sitemap", "crawl-delay", "host", "clean-param", "noindex"}


# ---------------------------------------------------------------- robots
def parse_robots(text):
    issues, groups, sitemaps, cur, in_agents = [], [], [], None, False
    if len(text.encode("utf-8", "replace")) > MAX_ROBOTS_BYTES:
        issues.append("file is over 500 KiB: Google ignores everything after that")
    for n, raw in enumerate(text.lstrip("﻿").splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if ":" not in line:
            issues.append(f"line {n}: not a 'field: value' line")
            continue
        k, v = line.split(":", 1)
        k, v = k.strip().lower(), v.strip()
        if k not in KNOWN:
            issues.append(f"line {n}: unknown directive {k[:30]!r}")
            continue
        if k == "sitemap":
            if re.match(r"^https?://", v, re.I):
                sitemaps.append(v)
            else:
                issues.append(f"line {n}: Sitemap must be an absolute http(s) URL")
        elif k == "user-agent":
            if not in_agents or cur is None:
                cur = {"agents": [], "rules": [], "crawl_delay": None}
                groups.append(cur)
            cur["agents"].append(v.lower())
            in_agents = True
        else:
            in_agents = False
            if cur is None:
                issues.append(f"line {n}: {k} before any User-agent line is ignored")
                continue
            if k in ("allow", "disallow"):
                if v and not v.startswith(("/", "*")):
                    issues.append(f"line {n}: path {v[:40]!r} should start with /")
                cur["rules"].append((k, v))
            elif k == "crawl-delay":
                try:
                    cur["crawl_delay"] = float(v)
                except ValueError:
                    issues.append(f"line {n}: bad Crawl-delay")
    return {"groups": [{"agents": g["agents"], "rules": [{"type": t, "path": p} for t, p in g["rules"]], "crawl_delay": g["crawl_delay"]} for g in groups],
            "sitemaps": sitemaps[:50], "issues": issues[:50], "_groups": groups}


def _rule_regex(path):
    pat = re.escape(path).replace(r"\*", ".*")
    if pat.endswith(r"\$"):
        pat = pat[:-2] + "$"
    return re.compile(pat)


def can_fetch_parsed(parsed, user_agent, url):
    """Return (allowed, matched_rule_or_None, group_agents). Uses the most specific matching group, else '*'."""
    p = urllib.parse.urlparse(url)
    path = (p.path or "/") + (("?" + p.query) if p.query else "")
    ua = user_agent.lower().split("/")[0].strip()
    best, best_len = None, -1
    rules, agents_used = [], []
    for g in parsed["_groups"]:
        for a in g["agents"]:
            if a != "*" and a and a in ua and len(a) > best_len:
                best_len = len(a)
    if best_len >= 0:
        sel = [g for g in parsed["_groups"] if any(a != "*" and a and a in ua and len(a) == best_len for a in g["agents"])]
    else:
        sel = [g for g in parsed["_groups"] if "*" in g["agents"]]
    for g in sel:
        rules += g["rules"]
        agents_used += g["agents"]
    match, mlen = None, -1
    for t, pth in rules:
        if not pth:
            continue
        if _rule_regex(pth).match(path):
            ln = len(pth)
            if ln > mlen or (ln == mlen and t == "allow"):
                match, mlen = (t, pth), ln
    return (match is None or match[0] == "allow"), (f"{match[0].title()}: {match[1]}" if match else None), sorted(set(agents_used))


def _origin(u):
    p = urllib.parse.urlparse(u if "://" in u else "https://" + u)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("need a site URL or host name (http/https)")
    return f"{p.scheme}://{p.netloc}"


def fetch_robots(site):
    origin = _origin(site)
    status, hdrs, body = _http.get(origin + "/robots.txt", timeout=10)
    text = body.decode("utf-8", "replace")
    if status == 200:
        policy = "rules apply"
    elif 400 <= status < 500:
        policy = "no usable robots.txt (4xx): crawlers treat everything as allowed"
        text = ""
    elif status >= 500:
        policy = "server error (5xx): Google treats the whole site as disallowed until it recovers"
        text = ""
    else:
        policy = f"unexpected status {status}"
        text = ""
    p = parse_robots(text)
    p["status"], p["policy"], p["origin"], p["content_type"] = status, policy, origin, hdrs.get("content-type")
    if status == 200 and "html" in (hdrs.get("content-type") or "").lower():
        p["issues"].append("robots.txt is served as HTML (a soft 404 or error page?)")
    return p


def public(p):
    return {k: v for k, v in p.items() if k != "_groups"}


# ---------------------------------------------------------------- sitemap
def _tag(el):
    return el.tag.rsplit("}", 1)[-1]


def validate_sitemap_xml(content, declared_bytes=None, truncated=False, sitemap_url=None):
    if isinstance(content, str):
        content = content.encode("utf-8")
    issues, size = [], declared_bytes if declared_bytes is not None else len(content)
    head = content[:4096].lower()
    if b"<!doctype" in head or b"<!entity" in content[:20000].lower():
        raise ValueError("XML with DOCTYPE/ENTITY declarations is refused")
    try:
        root = ET.fromstring(content)
    except ET.ParseError as e:
        if truncated:
            return {"valid": False, "issues": ["XML is cut off because the download cap (2 MB) was reached; cannot validate fully"], "type": "unknown"}
        raise ValueError(f"not well-formed XML: {e}")
    kind = _tag(root)
    if kind not in ("urlset", "sitemapindex"):
        raise ValueError(f"root element is <{kind}>, expected <urlset> or <sitemapindex>")
    if "sitemaps.org/schemas/sitemap" not in (root.tag.split("}")[0] if "}" in root.tag else ""):
        issues.append("missing the sitemaps.org namespace on the root element")
    child_tag = "url" if kind == "urlset" else "sitemap"
    entries = [c for c in root if _tag(c) == child_tag]
    other = [c for c in root if _tag(c) != child_tag]
    if other:
        issues.append(f"{len(other)} unexpected child element(s) under root, e.g. <{_tag(other[0])}>")
    if len(entries) > MAX_URLS:
        issues.append(f"{len(entries)} entries: limit is {MAX_URLS}; split into several sitemaps")
    if size > MAX_SITEMAP_BYTES:
        issues.append(f"{size} bytes uncompressed: limit is 50 MB ({MAX_SITEMAP_BYTES})")
    now = datetime.now(timezone.utc)
    locs, bad_loc, bad_mod, future, dup, offhost, bad_prio, bad_freq, nonhttps = [], [], [], 0, 0, 0, 0, 0, 0
    seen = set()
    host = urllib.parse.urlparse(sitemap_url).netloc if sitemap_url else None
    for en in entries:
        f = {_tag(c): (c.text or "").strip() for c in en}
        loc = f.get("loc", "")
        pu = urllib.parse.urlparse(loc)
        if not loc or pu.scheme not in ("http", "https") or not pu.netloc or len(loc) > 2048:
            bad_loc.append(loc[:80])
        else:
            if loc in seen:
                dup += 1
            seen.add(loc)
            if host and pu.netloc != host:
                offhost += 1
            locs.append(loc)
        lm = f.get("lastmod")
        if lm is not None:
            if not LASTMOD.match(lm):
                bad_mod.append(lm[:40])
            else:
                try:
                    dp = lm[:10]
                    dp = dp + ("-01-01" if len(dp) == 4 else "-01" if len(dp) == 7 else "")
                    if datetime.strptime(dp, "%Y-%m-%d").date() > now.date():
                        future += 1
                except ValueError:
                    bad_mod.append(lm[:40])
        if kind == "urlset":
            if "priority" in f:
                try:
                    if not 0 <= float(f["priority"]) <= 1:
                        bad_prio += 1
                except ValueError:
                    bad_prio += 1
            if "changefreq" in f and f["changefreq"].lower() not in CHANGEFREQ:
                bad_freq += 1
    if bad_loc:
        issues.append(f"{len(bad_loc)} entries with a missing/invalid <loc> (must be absolute http(s), max 2048 chars), e.g. {bad_loc[0]!r}")
    if bad_mod:
        issues.append(f"{len(bad_mod)} invalid <lastmod> values (use W3C datetime like 2026-01-31 or 2026-01-31T10:00:00Z), e.g. {bad_mod[0]!r}")
    if future:
        issues.append(f"{future} <lastmod> dates are in the future")
    if dup:
        issues.append(f"{dup} duplicate <loc> values")
    if offhost:
        issues.append(f"{offhost} URLs are on a different host than the sitemap (ignored by search engines unless proven)")
    if bad_prio:
        issues.append(f"{bad_prio} <priority> values outside 0.0-1.0")
    if bad_freq:
        issues.append(f"{bad_freq} invalid <changefreq> values")
    if not entries:
        issues.append("no entries")
    if truncated:
        issues.append("download capped at 2 MB: counts below cover only the part read")
    out = {"type": "sitemap index" if kind == "sitemapindex" else "urlset", "entries": len(entries), "valid": not issues, "bytes": size, "issues": issues[:30]}
    if kind == "sitemapindex":
        out["child_sitemaps"] = locs[:50]
    else:
        out["sample_urls"] = locs[:5]
    return out


def _inflate(body, url, hdrs):
    if url.lower().split("?")[0].endswith(".gz") or body[:2] == b"\x1f\x8b":
        d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        out = d.decompress(body, INFLATE_CAP)
        if d.unconsumed_tail:
            raise ValueError("gzipped sitemap inflates to over 10 MB; too large to check here")
        return out
    return body


def validate_sitemap_url(url, max_children=0):
    _origin(url)
    status, hdrs, body = _http.get(url, timeout=15)
    if status != 200:
        raise ValueError(f"HTTP {status} fetching {url}")
    truncated = len(body) >= _http.MAX_BYTES
    declared = int(hdrs["content-length"]) if hdrs.get("content-length", "").isdigit() and "content-encoding" not in hdrs else None
    r = validate_sitemap_xml(_inflate(body, url, hdrs), declared_bytes=declared, truncated=truncated, sitemap_url=url)
    r["url"], r["http_status"] = url, status
    if r.get("type") == "sitemap index" and max_children:
        kids = []
        for c in r.get("child_sitemaps", [])[:min(max_children, 5)]:
            try:
                st, h2, b2 = _http.get(c, timeout=15)
                if st != 200:
                    kids.append({"url": c, "error": f"HTTP {st}"}); continue
                k = validate_sitemap_xml(_inflate(b2, c, h2), truncated=len(b2) >= _http.MAX_BYTES, sitemap_url=c)
                if k.get("type") == "sitemap index":
                    k["issues"].append("nested sitemap index: indexes may not contain other indexes")
                    k["valid"] = False
                kids.append({"url": c, "type": k["type"], "entries": k.get("entries"), "valid": k["valid"], "issues": k["issues"][:5]})
            except ValueError as e:
                kids.append({"url": c, "error": str(e)})
        r["children_checked"] = kids
    return r


# ---------------------------------------------------------------- tools
@s.tool("fetch_robots", "Fetch https://<site>/robots.txt and return the parsed groups, sitemaps, HTTP-status policy and problems. Own sites only.",
        {"site": {"type": "string", "description": "site URL or host, e.g. https://example.com"}}, ["site"])
def fetch_robots_tool(site):
    return public(fetch_robots(site))


@s.tool("can_fetch", "Say whether a user agent may fetch a URL according to the site's live robots.txt (RFC 9309 matching: longest rule wins, Allow wins ties, * and $ supported).",
        {"url": {"type": "string"}, "user_agent": {"type": "string", "description": "default Googlebot"}}, ["url"])
def can_fetch(url, user_agent="Googlebot"):
    if not isinstance(user_agent, str) or not user_agent.strip():
        raise ValueError("user_agent must be a non-empty string")
    p = urllib.parse.urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("url must be an http(s) URL")
    rb = fetch_robots(url)
    if rb["status"] >= 500:
        allowed, rule, agents = False, "robots.txt unavailable (5xx)", []
    elif rb["status"] != 200:
        allowed, rule, agents = True, None, []
    else:
        allowed, rule, agents = can_fetch_parsed(rb, user_agent, url)
    return {"url": url, "user_agent": user_agent, "allowed": allowed, "matched_rule": rule, "matched_group": agents, "robots_status": rb["status"], "policy": rb["policy"]}


@s.tool("can_fetch_text", "Same as can_fetch but against pasted robots.txt text (offline).",
        {"robots_txt": {"type": "string"}, "url": {"type": "string"}, "user_agent": {"type": "string"}}, ["robots_txt", "url"])
def can_fetch_text(robots_txt, url, user_agent="Googlebot"):
    p = parse_robots(robots_txt[:600000])
    allowed, rule, agents = can_fetch_parsed(p, user_agent or "Googlebot", url)
    return {"allowed": allowed, "matched_rule": rule, "matched_group": agents, "issues": p["issues"]}


@s.tool("find_sitemaps", "Find a site's sitemaps: Sitemap lines in robots.txt, falling back to /sitemap.xml and /sitemap_index.xml.", {"site": {"type": "string"}}, ["site"])
def find_sitemaps(site):
    rb = fetch_robots(site)
    found = [{"url": u, "source": "robots.txt"} for u in rb["sitemaps"]]
    if not found:
        for path in ("/sitemap.xml", "/sitemap_index.xml"):
            try:
                st, h, b = _http.get(rb["origin"] + path, timeout=10, max_bytes=2048)
            except ValueError:
                continue
            if st == 200 and (b.lstrip()[:5] in (b"<?xml", b"<urls", b"<site") or b[:2] == b"\x1f\x8b"):
                found.append({"url": rb["origin"] + path, "source": "default location (not listed in robots.txt)"})
    return {"origin": rb["origin"], "robots_status": rb["status"], "sitemaps": found, "advice": [] if rb["sitemaps"] else ["add a 'Sitemap: https://.../sitemap.xml' line to robots.txt"]}


@s.tool("validate_sitemap", "Fetch a sitemap URL and validate it: URL count vs 50,000, size vs 50 MB, lastmod format, loc validity, duplicates, index vs urlset; optionally check up to 5 child sitemaps of an index.",
        {"url": {"type": "string"}, "max_children": {"type": "integer", "description": "for sitemap indexes: how many child sitemaps to fetch (0-5, default 0)"}}, ["url"])
def validate_sitemap(url, max_children=0):
    if not isinstance(max_children, int) or not 0 <= max_children <= 5:
        raise ValueError("max_children must be 0-5")
    return validate_sitemap_url(url, max_children)


@s.tool("validate_sitemap_text", "Validate pasted sitemap XML (offline).", {"xml": {"type": "string"}}, ["xml"])
def validate_sitemap_text(xml):
    return validate_sitemap_xml(xml[:5_000_000])


if __name__ == "__main__":
    s.run()
