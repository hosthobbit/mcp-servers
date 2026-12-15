#!/usr/bin/env python3
"""MCP server: extract title, meta, canonical, robots, Open Graph, Twitter, hreflang, headings and image alt gaps from a page's HTML or URL."""
import os, re, sys
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _http

# Limits: reads the HTML as served (no JavaScript is run, so client-side-injected tags are invisible);
# one page only; output lists are capped. Heading/alt checks are structural, not a full accessibility audit.
MAX_HTML = 2 * 1024 * 1024
CAP = 50
s = Server("html-meta-extract", "0.1.0")
VOID_SKIP = {"script", "style", "noscript", "template", "svg"}


class Page(HTMLParser):
    """Single-pass collector shared by the web/SEO servers."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.title = None; self.in_title = False; self.in_head = False
        self.lang = None; self.metas = []; self.links = []; self.anchors = []
        self.headings = []; self.images = []; self.jsonld = []; self.scripts = []
        self.text = []; self.has_microdata = False; self.skip = 0
        self._h = None; self._a = None; self._ld = None; self.html_attrs = {}

    def handle_starttag(self, tag, attrs):
        a = {k: (v if v is not None else "") for k, v in attrs}
        if tag == "html":
            self.html_attrs = a; self.lang = a.get("lang") or a.get("xml:lang")
        elif tag == "head":
            self.in_head = True
        elif tag == "body":
            self.in_head = False
        elif tag == "title" and self.title is None:
            self.in_title = True; self.title = ""
        elif tag == "meta":
            self.metas.append(a)
        elif tag == "link":
            self.links.append(a)
        elif tag == "img":
            self.images.append(a)
        elif tag == "script":
            self.scripts.append(a)
            if (a.get("type") or "").lower().split(";")[0].strip() == "application/ld+json":
                self._ld = []
        elif tag in ("h1", "h2", "h3", "h4", "h5", "h6"):
            self._h = [int(tag[1]), []]
        elif tag == "a" and a.get("href") is not None:
            self._a = {"href": a["href"], "rel": a.get("rel", ""), "text": []}
            self.anchors.append(self._a)
        if "itemscope" in a:
            self.has_microdata = True
        if tag in VOID_SKIP:
            self.skip += 1

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag in VOID_SKIP:
            self.skip -= 1
        if tag == "script":
            self._ld = None

    def handle_endtag(self, tag):
        if tag == "title":
            self.in_title = False
        elif tag == "head":
            self.in_head = False
        elif tag == "script" and self._ld is not None:
            self.jsonld.append("".join(self._ld)); self._ld = None
        elif tag in ("h1", "h2", "h3", "h4", "h5", "h6") and self._h and self._h[0] == int(tag[1]):
            self.headings.append({"level": self._h[0], "text": re.sub(r"\s+", " ", "".join(self._h[1])).strip()})
            self._h = None
        elif tag == "a":
            self._a = None
        if tag in VOID_SKIP and self.skip > 0:
            self.skip -= 1

    def handle_data(self, data):
        if self._ld is not None:
            self._ld.append(data); return
        if self.in_title:
            self.title += data
        if self.skip:
            return
        if self._h is not None:
            self._h[1].append(data)
        if self._a is not None:
            self._a["text"].append(data)
        if not self.in_head:
            self.text.append(data)


def parse(html):
    if not isinstance(html, str):
        raise ValueError("html must be a string")
    if len(html) > MAX_HTML:
        raise ValueError(f"html too large (limit {MAX_HTML} characters)")
    p = Page()
    p.feed(html); p.close()
    return p


def decode(body, headers):
    m = re.search(r"charset=([\w-]+)", (headers or {}).get("content-type", ""), re.I) or re.search(rb"<meta[^>]+charset=[\"']?([\w-]+)", body[:4096], re.I)
    enc = (m.group(1).decode() if m and isinstance(m.group(1), bytes) else (m.group(1) if m else "utf-8"))
    try:
        return body.decode(enc, errors="replace")
    except LookupError:
        return body.decode("utf-8", errors="replace")


def get_html(url, html=None):
    """Return (html, final_url_hint, status, headers). Exactly one of url/html is needed; html wins offline."""
    if html:
        return html, url, None, {}
    if not url:
        raise ValueError("provide either html or url")
    status, headers, body = _http.get(url)
    if status >= 400:
        raise ValueError(f"HTTP {status} fetching {urlparse(url).hostname}")
    return decode(body, headers), url, status, headers


def meta_map(p, attr, prefixes):
    out = {}
    for m in p.metas:
        k = (m.get(attr) or "").strip()
        if k.lower().startswith(prefixes) and "content" in m:
            out.setdefault(k.lower(), m["content"].strip())
    return out


def extract(html, url=None):
    p = parse(html)
    base = url or None
    j = (lambda h: urljoin(base, h) if base and h else h)
    names = {(m.get("name") or "").lower(): m.get("content", "") for m in p.metas if m.get("name")}
    rels = lambda r: [l for l in p.links if r in (l.get("rel") or "").lower().split()]
    canon = rels("canonical")
    robots = names.get("robots", "")
    googlebot = names.get("googlebot", "")
    directives = {d.strip().lower() for d in (robots + "," + googlebot).split(",") if d.strip()}
    heads = p.headings
    issues = []
    h1s = [h for h in heads if h["level"] == 1]
    if not h1s: issues.append("no h1")
    if len(h1s) > 1: issues.append(f"{len(h1s)} h1 elements")
    prev = 0
    for h in heads:
        if prev and h["level"] > prev + 1:
            issues.append(f"heading level skipped: h{prev} -> h{h['level']} (\"{h['text'][:40]}\")")
        if not h["text"]:
            issues.append(f"empty h{h['level']}")
        prev = h["level"]
    no_alt = [i for i in p.images if "alt" not in i]
    icons = [{"rel": l.get("rel"), "href": j(l.get("href")), "sizes": l.get("sizes")} for l in p.links
             if "icon" in (l.get("rel") or "").lower().split() or (l.get("rel") or "").lower() in ("shortcut icon", "apple-touch-icon")]
    return {
        "title": re.sub(r"\s+", " ", p.title).strip() if p.title is not None else None,
        "meta_description": names.get("description"),
        "canonical": j(canon[0].get("href")) if canon else None,
        "canonical_count": len(canon),
        "robots": {"content": robots or None, "googlebot": googlebot or None, "noindex": "noindex" in directives or "none" in directives,
                   "nofollow": "nofollow" in directives or "none" in directives},
        "lang": p.lang, "viewport": names.get("viewport"),
        "charset": next((m["charset"] for m in p.metas if "charset" in m), None),
        "generator": names.get("generator"),
        "open_graph": meta_map(p, "property", ("og:", "article:", "fb:")),
        "twitter": {**meta_map(p, "name", ("twitter:",)), **meta_map(p, "property", ("twitter:",))},
        "hreflang": [{"lang": l.get("hreflang"), "href": j(l.get("href"))} for l in rels("alternate") if l.get("hreflang")][:CAP],
        "favicons": icons[:10] or None,
        "headings": heads[:100],
        "outline": [("  " * (h["level"] - 1)) + f"h{h['level']} {h['text'][:80]}" for h in heads[:100]],
        "heading_issues": issues[:20],
        "images": {"total": len(p.images), "missing_alt": len(no_alt),
                   "empty_alt_decorative": sum(1 for i in p.images if i.get("alt") == "" ),
                   "missing_alt_samples": [(i.get("src") or i.get("data-src") or "")[:120] for i in no_alt[:CAP]]},
        "note": "Static HTML only: tags added by JavaScript are not seen. Empty alt=\"\" is valid for decorative images.",
    }


@s.tool("extract_meta", "Extract SEO/meta data from a page: title, description, canonical, robots, Open Graph, Twitter cards, hreflang, lang, favicon, viewport, heading outline and images missing alt. Give html (works offline) and/or url (fetched safely; static HTML only, no JavaScript).",
        {"html": {"type": "string", "description": "Raw HTML (used instead of fetching)"},
         "url": {"type": "string", "description": "Page URL; also used to resolve relative links when html is given"}})
def extract_meta(html=None, url=None):
    h, u, status, _ = get_html(url, html)
    r = extract(h, u)
    if status:
        r["http_status"] = status
    return r


if __name__ == "__main__":
    s.run()
