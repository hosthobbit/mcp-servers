#!/usr/bin/env python3
"""MCP server: score a page's on-page SEO basics from its HTML and return a prioritised fix list."""
import os, re, sys
from urllib.parse import urljoin, urlparse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
from html_meta_extract import parse, extract, get_html

# Limits: a rule-of-thumb checklist on one page's static HTML, not a ranking prediction. Thresholds are common
# guidance (title ~30-60 characters, description ~70-160) and search engines do not publish hard limits.
# No JavaScript rendering, no speed/Core Web Vitals, no backlink or keyword-volume data.
s = Server("seo-onpage-audit", "0.1.0")
DEDUCT = {"high": 15, "medium": 8, "low": 3}
SEV_ORDER = {"high": 0, "medium": 1, "low": 2}


def audit(html, url=None, keyword=None):
    p = parse(html)
    m = extract(html, url)
    fixes = []
    add = lambda sev, issue, fix: fixes.append({"severity": sev, "issue": issue, "fix": fix})
    title = m["title"]
    if not title:
        add("high", "Missing <title>", "Add a unique, descriptive title of about 30-60 characters.")
    elif len(title) < 30:
        add("medium", f"Title is short ({len(title)} characters)", "Expand to roughly 30-60 characters with the main topic first.")
    elif len(title) > 60:
        add("low", f"Title is long ({len(title)} characters) and may be truncated in results", "Trim to about 60 characters.")
    d = m["meta_description"]
    if not d:
        add("medium", "Missing meta description", "Add a 70-160 character summary that earns the click.")
    elif len(d) < 70:
        add("low", f"Meta description is short ({len(d)} characters)", "Aim for 70-160 characters.")
    elif len(d) > 160:
        add("low", f"Meta description is long ({len(d)} characters)", "Trim to about 160 characters.")
    h1s = [h for h in m["headings"] if h["level"] == 1]
    if not h1s:
        add("high", "No H1 heading", "Add one H1 that states the page topic.")
    elif len(h1s) > 1:
        add("medium", f"{len(h1s)} H1 headings", "Use a single H1; make the others H2.")
    elif not h1s[0]["text"]:
        add("medium", "H1 is empty", "Put the page topic text in the H1.")
    for i in m["heading_issues"]:
        if i.startswith("heading level skipped"):
            add("low", i, "Keep heading levels sequential."); break
    words = len(re.findall(r"\b[\w'’-]+\b", " ".join(p.text)))
    if words < 100:
        add("high", f"Very thin content ({words} words)", "Add substantive, original copy.")
    elif words < 300:
        add("medium", f"Thin content ({words} words)", "Pages usually need 300+ words unless the page is a tool or listing.")
    imgs = m["images"]
    cov = None
    if imgs["total"]:
        cov = round(100 * (imgs["total"] - imgs["missing_alt"]) / imgs["total"])
        if imgs["missing_alt"]:
            add("medium" if cov < 80 else "low", f"{imgs['missing_alt']} of {imgs['total']} images have no alt attribute", "Add descriptive alt text (alt=\"\" for purely decorative images).")
    internal = external = nofollow = 0
    base_host = (urlparse(url).hostname or "").lower().removeprefix("www.") if url else None
    for a in p.anchors:
        href = a["href"].strip()
        if not href or href.startswith(("#", "mailto:", "tel:", "javascript:")):
            continue
        full = urljoin(url, href) if url else href
        host = (urlparse(full).hostname or "").lower().removeprefix("www.")
        if not host or (base_host and host == base_host) or (not url and not urlparse(href).scheme and not href.startswith("//")):
            internal += 1
        else:
            external += 1
        if "nofollow" in (a["rel"] or "").lower():
            nofollow += 1
    if internal == 0:
        add("medium", "No internal links found", "Link to related pages on your own site.")
    if not m["canonical"]:
        add("medium", "No canonical URL", "Add <link rel=\"canonical\"> pointing at the preferred URL.")
    elif m["canonical_count"] > 1:
        add("high", "More than one canonical tag", "Keep exactly one canonical tag.")
    if m["robots"]["noindex"]:
        add("high", "Page is set to noindex", "Remove noindex unless you deliberately want this page out of search.")
    if not m["viewport"]:
        add("high", "No viewport meta tag", "Add <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">.")
    if not m["lang"]:
        add("low", "No lang attribute on <html>", "Add e.g. <html lang=\"en-GB\">.")
    ld = [b for b in p.jsonld if b.strip()]
    structured = bool(ld) or p.has_microdata
    if not structured:
        add("low", "No structured data found", "Add JSON-LD (Organization, LocalBusiness, Article, Product, FAQPage...) where it applies.")
    og = m["open_graph"]
    missing_og = [k for k in ("og:title", "og:description", "og:image") if not og.get(k)]
    if missing_og:
        add("low", "Missing Open Graph tags: " + ", ".join(missing_og), "Add them so shares show a proper preview.")
    kw_res = None
    if keyword:
        k = keyword.lower().strip()
        kw_res = {"in_title": bool(title and k in title.lower()), "in_h1": any(k in h["text"].lower() for h in h1s),
                  "in_description": bool(d and k in d.lower()), "occurrences_in_body": " ".join(p.text).lower().count(k)}
        if not kw_res["in_title"]:
            add("medium", f"Keyword \"{keyword}\" not in title", "Work the main phrase into the title naturally.")
        if not kw_res["in_h1"]:
            add("low", f"Keyword \"{keyword}\" not in H1", "Mention it in the H1 if it reads naturally.")
    fixes.sort(key=lambda f: SEV_ORDER[f["severity"]])
    score = max(0, 100 - sum(DEDUCT[f["severity"]] for f in fixes))
    return {"score": score, "grade": "good" if score >= 85 else "needs work" if score >= 60 else "poor",
            "metrics": {"title_length": len(title) if title else 0, "description_length": len(d) if d else 0, "h1_count": len(h1s),
                        "word_count": words, "images": imgs["total"], "alt_coverage_percent": cov,
                        "internal_links": internal, "external_links": external, "nofollow_links": nofollow,
                        "canonical": m["canonical"], "noindex": m["robots"]["noindex"], "viewport": bool(m["viewport"]),
                        "structured_data": structured, "open_graph_tags": len(og)},
            "keyword": kw_res, "fixes": fixes,
            "note": "Rule-of-thumb checks on static HTML; not a ranking prediction. Without a url, link internal/external split treats relative links as internal."}


@s.tool("audit_html", "Score on-page SEO (title, description, H1, word count, alt coverage, links, canonical, noindex, viewport, structured data, Open Graph) from raw HTML and return a prioritised fix list. Offline; pure analysis.",
        {"html": {"type": "string"}, "url": {"type": "string", "description": "Optional page URL, used to tell internal from external links"},
         "keyword": {"type": "string", "description": "Optional target keyword to check in title/H1/description"}}, ["html"])
def audit_html(html, url=None, keyword=None):
    if not html or not html.strip():
        raise ValueError("html is empty")
    return audit(html, url, keyword)


@s.tool("audit_url", "Fetch one page (SSRF-safe, static HTML only) and run the on-page SEO audit.",
        {"url": {"type": "string"}, "keyword": {"type": "string"}}, ["url"])
def audit_url(url, keyword=None):
    h, u, _, _ = get_html(url)
    return audit(h, u, keyword)


if __name__ == "__main__":
    s.run()
