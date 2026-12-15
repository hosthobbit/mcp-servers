#!/usr/bin/env python3
"""MCP server: passively detect WordPress, theme and plugin slugs and versions from a homepage's HTML and headers."""
import html as htmllib, os, re, sys
from urllib.parse import urlparse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _http
from html_meta_extract import parse, get_html

# For sites you own or administer (for example to plan updates). PASSIVE: reads the one homepage response you give
# it (or the single fetch of the URL). It never requests /wp-login.php, /wp-json, readme.html, plugin folders or any
# other path. Limits: sites that hide the generator tag, strip ver= strings, or serve optimised/combined assets by
# CDN will show little or nothing; "ver=" is an asset version and may not equal the plugin version; plugins that
# load no front-end assets are invisible. It reports versions only and makes no vulnerability claims.
s = Server("wp-site-fingerprint", "0.1.0")
CAP = 60
ASSET = re.compile(r"wp-content/(themes|plugins|mu-plugins)/([A-Za-z0-9_.\-]+)/([^\s\"'<>)]*)", re.I)
VER = re.compile(r"[?&]ver=([A-Za-z0-9_.\-]+)", re.I)
GEN = re.compile(r"^\s*WordPress\s*([\d.]+(?:-[\w.]+)?)?", re.I)


def fingerprint(html, headers=None):
    headers = {k.lower(): v for k, v in (headers or {}).items()}
    p = parse(html)
    raw = htmllib.unescape(html.replace("\\/", "/"))
    ev, ver, conf = [], None, 0

    gens = [m.get("content", "") for m in p.metas if (m.get("name") or "").lower() == "generator"]
    for g in gens:
        mm = GEN.match(g)
        if mm:
            conf += 3; ev.append(f"generator meta: {g[:60]}")
            if mm.group(1):
                ver = {"version": mm.group(1), "source": "generator meta tag"}
    if "/wp-content/" in raw or "wp-content/" in raw:
        conf += 2; ev.append("wp-content asset paths")
    if "wp-includes/" in raw:
        conf += 2; ev.append("wp-includes asset paths")
    rest = {}
    for l in p.links:
        rel = (l.get("rel") or "").lower(); href = l.get("href") or ""
        if "api.w.org" in rel or "api.w.org" in href:
            conf += 2; rest["rest_api_link"] = True; ev.append("REST API discovery link (api.w.org)")
        if "alternate" in rel and re.search(r"/feed/?(\"|$|\?)|/comments/feed|\?feed=", href):
            rest.setdefault("feeds", []).append(href[:120])
        if "EditURI" in l.get("rel", "") or "xmlrpc.php" in href:
            rest["xmlrpc_rsd_link"] = True; ev.append("RSD/xmlrpc link")
        if rel == "pingback":
            rest["pingback_link"] = True
    if rest.get("feeds"):
        ev.append("WordPress-style feed links"); conf += 1
    emoji = "wp-emoji-release" in raw or "wpemojiSettings" in raw
    if emoji:
        conf += 1; ev.append("WordPress emoji script")
        mm = re.search(r"wp-emoji-release\.min\.js\?ver=([\w.\-]+)", raw)
        if mm and not ver:
            ver = {"version": mm.group(1), "source": "emoji script ver= (usually the core version)"}
    for src in (p.scripts, p.links):
        for a in src:
            u = a.get("src") or a.get("href") or ""
            if "wp-includes/" in u and not ver:
                mm = VER.search(htmllib.unescape(u))
                if mm and re.match(r"^\d+\.\d+(\.\d+)?$", mm.group(1)) and ("block-library" in u or "jquery" not in u):
                    ver = {"version": mm.group(1), "source": "wp-includes asset ver= (probable core version)"}
    if "wp-block-" in raw or "wp-block-library" in raw:
        ev.append("block editor (Gutenberg) styles")
    if "x-pingback" in headers:
        conf += 2; ev.append("X-Pingback header")
    if "api.w.org" in headers.get("link", ""):
        conf += 2; ev.append("REST Link header"); rest["rest_api_link"] = True
    if re.search(r"wordpress", headers.get("x-powered-by", "") + headers.get("x-generator", ""), re.I):
        conf += 1; ev.append("WordPress mentioned in X-Powered-By/X-Generator")

    found = {"themes": {}, "plugins": {}, "mu-plugins": {}}
    for m in ASSET.finditer(raw):
        kind, slug, rest_path = m.group(1).lower(), m.group(2), m.group(3)
        d = found[kind].setdefault(slug, set())
        mm = VER.search(rest_path)
        if mm:
            d.add(mm.group(1))
    if any(found.values()):
        conf += 1
    fmt = lambda d: [{"slug": k, "versions_seen": sorted(v)[:3] or None} for k, v in sorted(d.items())][:CAP]
    level = "high" if conf >= 5 else "medium" if conf >= 3 else "low" if conf >= 1 else "none"
    return {"is_wordpress": level in ("high", "medium"), "confidence": level, "evidence": ev[:20],
            "core_version": ver, "theme": fmt(found["themes"]), "plugins": fmt(found["plugins"]),
            "mu_plugins": fmt(found["mu-plugins"]), "discovery": rest or None,
            "notes": ["Passive homepage-only detection, for sites you own or administer.",
                      "ver= strings are asset versions and may differ from the real plugin or theme version; many sites hide or strip them.",
                      "Absence of a plugin here does not mean it is not installed. Check versions against the vendor's changelog yourself."]}


@s.tool("fingerprint_html", "Detect WordPress from homepage HTML (and optionally response headers): generator version, theme and plugin slugs with ver= strings, REST/feed/pingback links, emoji and wp-includes hints. Pure analysis, no network. For sites you own or administer.",
        {"html": {"type": "string"}, "headers": {"type": "object", "description": "Optional response headers (name -> value)"}}, ["html"])
def fingerprint_html(html, headers=None):
    if not html or not html.strip():
        raise ValueError("html is empty")
    if headers is not None and not isinstance(headers, dict):
        raise ValueError("headers must be an object")
    return fingerprint(html, headers)


@s.tool("fingerprint_url", "Fetch ONE page (the URL you give, normally the homepage; SSRF-safe) and fingerprint it passively. Never requests any other path. For sites you own or administer.",
        {"url": {"type": "string"}}, ["url"])
def fingerprint_url(url):
    h, _, status, headers = get_html(url)
    r = fingerprint(h, headers)
    r["http_status"] = status
    return r


if __name__ == "__main__":
    s.run()
