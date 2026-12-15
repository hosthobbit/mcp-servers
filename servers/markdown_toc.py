#!/usr/bin/env python3
"""MCP server: list Markdown headings, build or refresh a table of contents with GitHub-style anchors, check heading order."""
import os, re, sys, unicodedata
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
from _sandbox import read_text

# Limits: ATX (#) and setext (===/---) headings only; GitHub-style slugs are an approximation of
# github.com's algorithm (ASCII and common Unicode letters work; exotic emoji/edge cases may differ).
# Headings written as raw HTML (<h2>) are not seen. Tools never write files: they return new text.

s = Server("markdown-toc", "0.1.0")
MAX_CHARS = 2_000_000
MAX_ITEMS = 500
TOC_OPEN, TOC_CLOSE = "<!-- TOC -->", "<!-- /TOC -->"
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
ATX = re.compile(r"^ {0,3}(#{1,6})(?:[ \t]+(.*?))?(?:[ \t]+#+)?[ \t]*$")
SETEXT = re.compile(r"^ {0,3}(=+|-+)[ \t]*$")

_PROP = {"text": {"type": "string", "description": "Markdown text (give this or path)"},
         "path": {"type": "string", "description": "Markdown file inside the allowed folder (MCP_ROOT)"}}


def get_text(text, path):
    if (text is None) == (path is None):
        raise ValueError("give exactly one of 'text' or 'path'")
    if path is not None:
        return read_text(path)
    if not isinstance(text, str):
        raise ValueError("'text' must be a string")
    if len(text) > MAX_CHARS:
        raise ValueError(f"text too large (limit {MAX_CHARS} characters)")
    return text


def _check_levels(lo, hi):
    for v in (lo, hi):
        if not isinstance(v, int) or isinstance(v, bool) or not 1 <= v <= 6:
            raise ValueError("min_level and max_level must be integers from 1 to 6")
    if lo > hi:
        raise ValueError("min_level must not be greater than max_level")


def clean_title(raw):
    """Heading source -> the visible text GitHub would slug (links, emphasis, code markers, html removed)."""
    t = re.sub(r"!\[([^\]]*)\]\([^)]*\)", r"\1", raw)
    t = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", t)
    t = re.sub(r"\[([^\]]*)\]\[[^\]]*\]", r"\1", t)
    t = re.sub(r"<[^>]+>", "", t)
    t = re.sub(r"`+", "", t)
    t = re.sub(r"(\*\*|\*|~~)", "", t)
    t = re.sub(r"(?<!\w)(_{1,2})(.+?)\1(?!\w)", r"\2", t)
    return t.strip()


def slugify(title):
    t = title.lower()
    out = []
    for ch in t:
        cat = unicodedata.category(ch)
        if ch in " \t":
            out.append("-")
        elif ch in "-_" or cat[0] in "LN" or cat in ("Mn", "Mc"):
            out.append(ch)
    return "".join(out)


def parse_headings(text):
    """Return [{'level','title','line','slug'}] ignoring code fences, front matter and HTML comments."""
    lines = text.splitlines()
    i = 0
    if lines and lines[0].lstrip("﻿").strip() in ("---", "+++"):
        mark = lines[0].lstrip("﻿").strip()
        for j in range(1, len(lines)):
            if lines[j].strip() in (mark, "..."):
                i = j + 1
                break
    out, fence, in_comment = [], None, False
    prev_para = None  # (line number, text) of a plain paragraph line directly above
    used = (set(), {})
    while i < len(lines):
        ln = lines[i]
        n = i + 1
        i += 1
        if fence:
            m = FENCE.match(ln)
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence) and not m.group(2).strip():
                fence = None
            prev_para = None
            continue
        if in_comment:
            if "-->" in ln:
                in_comment = False
            continue
        if ln.lstrip().startswith("<!--") and "-->" not in ln:
            in_comment = True
            prev_para = None
            continue
        m = FENCE.match(ln)
        if m and not (m.group(1)[0] == "`" and "`" in m.group(2)):
            fence = m.group(1)
            prev_para = None
            continue
        m = ATX.match(ln)
        if m:
            add(out, used, len(m.group(1)), (m.group(2) or "").strip(), n)
            prev_para = None
            continue
        m = SETEXT.match(ln)
        if m and prev_para:
            add(out, used, 1 if m.group(1)[0] == "=" else 2, prev_para[1].strip(), prev_para[0])
            prev_para = None
            continue
        if ln.strip() and not ln.startswith(("    ", "\t")) and not re.match(r"^ {0,3}([-*+]|\d+[.)])\s", ln) \
                and not ln.lstrip().startswith((">", "|", "<")):
            prev_para = (n, ln)
        else:
            prev_para = None
    return out


def add(out, used, level, raw, line):
    title = clean_title(raw)
    base = slugify(title)
    seen, counts = used
    slug = base
    if base in seen:
        k = counts.get(base, 0) + 1
        while f"{base}-{k}" in seen:
            k += 1
        counts[base] = k
        slug = f"{base}-{k}"
    seen.add(slug)
    out.append({"level": level, "title": title, "line": line, "slug": slug})


def build_toc(headings, lo, hi, bullet="-"):
    sel = [h for h in headings if lo <= h["level"] <= hi and h["title"]]
    if not sel:
        return ""
    base = min(h["level"] for h in sel)
    return "\n".join(f"{'  ' * (h['level'] - base)}{bullet} [{h['title'].replace('[', chr(92) + '[').replace(']', chr(92) + ']')}](#{h['slug']})" for h in sel)


@s.tool("headings", "List headings (level, title, line number, GitHub-style slug) of Markdown text or a file. Ignores code fences.",
        _PROP)
def headings(text=None, path=None):
    hs = parse_headings(get_text(text, path))
    return {"count": len(hs), "headings": hs[:MAX_ITEMS], "truncated": len(hs) > MAX_ITEMS}


@s.tool("generate_toc", "Build a nested Markdown table of contents (links use GitHub anchors; duplicate headings get -1, -2). Returns the TOC text only.",
        {**_PROP, "min_level": {"type": "integer", "description": "default 2 (skip the page title)"},
         "max_level": {"type": "integer", "description": "default 4"}})
def generate_toc(text=None, path=None, min_level=2, max_level=4):
    _check_levels(min_level, max_level)
    return build_toc(parse_headings(get_text(text, path)), min_level, max_level)


@s.tool("update_toc", f"Replace the content between {TOC_OPEN} and {TOC_CLOSE} with a fresh TOC and return the full new text (nothing is written to disk). Errors if the markers are missing or malformed.",
        {**_PROP, "min_level": {"type": "integer", "description": "default 2"}, "max_level": {"type": "integer", "description": "default 4"}})
def update_toc(text=None, path=None, min_level=2, max_level=4):
    _check_levels(min_level, max_level)
    src = get_text(text, path)
    nl = "\r\n" if "\r\n" in src else "\n"
    o, c = src.count(TOC_OPEN), src.count(TOC_CLOSE)
    if o != 1 or c != 1:
        raise ValueError(f"need exactly one {TOC_OPEN} and one {TOC_CLOSE} marker (found {o} and {c})")
    a, b = src.index(TOC_OPEN), src.index(TOC_CLOSE)
    if b < a:
        raise ValueError("closing TOC marker comes before the opening marker")
    head, tail = src[:a + len(TOC_OPEN)], src[b:]
    toc = build_toc(parse_headings(head + nl + tail), min_level, max_level).replace("\n", nl)
    return head + nl + (toc + nl if toc else "") + tail


@s.tool("check_heading_order", "Report skipped heading levels (H2 then H4), multiple H1s, first heading not H1, empty headings. Ignores code fences.",
        _PROP)
def check_heading_order(text=None, path=None):
    hs = parse_headings(get_text(text, path))
    issues = []
    h1 = [h for h in hs if h["level"] == 1]
    if len(h1) > 1:
        for h in h1[1:]:
            issues.append({"line": h["line"], "issue": "multiple H1", "detail": f"'{h['title']}' (first H1 is on line {h1[0]['line']})"})
    if hs and hs[0]["level"] != 1:
        issues.append({"line": hs[0]["line"], "issue": "first heading is not H1", "detail": f"starts at H{hs[0]['level']}"})
    prev = None
    for h in hs:
        if not h["title"]:
            issues.append({"line": h["line"], "issue": "empty heading", "detail": ""})
        if prev and h["level"] > prev["level"] + 1:
            issues.append({"line": h["line"], "issue": "skipped level",
                           "detail": f"H{prev['level']} (line {prev['line']}) to H{h['level']}"})
        prev = h
    return {"ok": not issues, "heading_count": len(hs), "issues": issues[:MAX_ITEMS]}


if __name__ == "__main__":
    s.run()
