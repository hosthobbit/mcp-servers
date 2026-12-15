#!/usr/bin/env python3
"""MCP server: lint Markdown (broken relative links and anchors, heading skips, unclosed fences, empty links, missing alt text, bare URLs, TODOs)."""
import os, re, sys, unicodedata
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
from _sandbox import read_text, safe_path, walk, root

# Limits: a pragmatic line-based linter, not a CommonMark parser. Never checks external http(s) links
# (no network). Link targets are only checked inside the sandbox folder (MCP_ROOT). Anchors are checked
# against GitHub-style heading slugs and explicit id=/name= attributes. Reference links are checked
# for undefined labels. Findings are capped.

s = Server("markdown-lint", "0.1.0")
MAX_CHARS = 2_000_000
MAX_FINDINGS = 200
MD_EXT = (".md", ".markdown", ".mdx")
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
ATX = re.compile(r"^ {0,3}(#{1,6})(?:[ \t]+(.*?))?(?:[ \t]+#+)?[ \t]*$")
INLINE_LINK = re.compile(r"(!?)\[((?:[^\[\]]|\[[^\]]*\])*)\]\(\s*(<[^>]*>|[^)\s]*)(?:\s+(?:\"[^\"]*\"|'[^']*'))?\s*\)")
REF_USE = re.compile(r"(?<!\])(!?)\[((?:[^\[\]]|\[[^\]]*\])+)\]\[([^\]]*)\]")
REF_DEF = re.compile(r"^ {0,3}\[([^\]]+)\]:\s*(<[^>]*>|\S+)")
BARE_URL = re.compile(r"(?<![\w(\"'<=\[/])https?://[^\s<>)\]\"']+")
TODO = re.compile(r"\b(TODO|FIXME|XXX|HACK)\b")
CODE_SPAN = re.compile(r"(`+)(.+?)\1")
SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
HTML_ID = re.compile(r"""<[a-zA-Z][^>]*\b(?:id|name)\s*=\s*["']([^"']+)["']""")
_slug_cache = {}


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


def slugify(title):
    out = []
    for ch in title.lower():
        if ch in " \t":
            out.append("-")
        elif ch in "-_" or unicodedata.category(ch)[0] in "LN" or unicodedata.category(ch) in ("Mn", "Mc"):
            out.append(ch)
    return "".join(out)


def visible_title(raw):
    t = re.sub(r"!\[([^\]]*)\]\([^)]*\)", r"\1", raw)
    t = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", t)
    t = re.sub(r"<[^>]+>|`+|\*\*|\*|~~", "", t)
    return re.sub(r"(?<!\w)(_{1,2})(.+?)\1(?!\w)", r"\2", t).strip()


def scan(text):
    """Split into structure: returns (lines_info, headings, anchors, unclosed_fences).
    lines_info: list of (lineno, raw_line, in_code) ."""
    info, heads, ids, fence, fence_line = [], [], set(), None, 0
    seen, counts = set(), {}
    for n, ln in enumerate(text.splitlines(), 1):
        m = FENCE.match(ln)
        if fence:
            info.append((n, ln, True))
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence) and not m.group(2).strip():
                fence = None
            continue
        if m and not (m.group(1)[0] == "`" and "`" in m.group(2)):
            fence, fence_line = m.group(1), n
            info.append((n, ln, True))
            continue
        info.append((n, ln, False))
        h = ATX.match(ln)
        if h:
            title = visible_title(h.group(2) or "")
            base = slugify(title)
            slug = base
            if base in seen:
                k = counts.get(base, 0) + 1
                while f"{base}-{k}" in seen:
                    k += 1
                counts[base] = k
                slug = f"{base}-{k}"
            seen.add(slug)
            heads.append({"level": len(h.group(1)), "title": title, "line": n, "slug": slug})
        ids.update(HTML_ID.findall(ln))
    return info, heads, ids | {h["slug"] for h in heads}, ([fence_line] if fence else [])


def strip_code(line):
    return CODE_SPAN.sub(lambda m: " " * len(m.group(0)), line)


def anchors_of_file(rel):
    """Anchor set of another Markdown file (cached per call batch)."""
    if rel not in _slug_cache:
        try:
            _slug_cache[rel] = scan(read_text(rel))[2]
        except (ValueError, OSError):
            _slug_cache[rel] = None
    return _slug_cache[rel]


def check_target(target, base_dir, own_anchors):
    """Return an error string for a link target, or None if fine / not checkable."""
    t = target.strip()
    if t.startswith("<") and t.endswith(">"):
        t = t[1:-1]
    if not t or SCHEME.match(t) or t.startswith("//"):
        return None
    path, _, frag = t.partition("#")
    path = path.partition("?")[0]
    if not path:
        if frag and frag.lower() not in {a.lower() for a in own_anchors} and frag not in ("top",):
            return f"anchor #{frag} not found in this document"
        return None
    from urllib.parse import unquote
    path = unquote(path)
    rel = path.lstrip("/") if path.startswith("/") else os.path.join(base_dir, path)
    try:
        full = safe_path(rel)
    except ValueError:
        return f"link points outside the allowed folder: {path}"
    if not os.path.exists(full):
        return f"file not found: {path}"
    if frag and os.path.isfile(full) and full.lower().endswith(MD_EXT):
        anchors = anchors_of_file(os.path.relpath(full, root()))
        if anchors is not None and frag.lower() not in {a.lower() for a in anchors}:
            return f"anchor #{frag} not found in {path}"
    return None


def lint_links(info, anchors, base_dir, add, exist=True):
    defs = {}
    for n, ln, code in info:
        if not code:
            m = REF_DEF.match(ln)
            if m:
                defs[m.group(1).strip().lower()] = (n, m.group(2))
    for lbl, (n, url) in defs.items():
        err = check_target(url, base_dir, anchors) if exist else None
        if err:
            add(n, "error", "broken-link", f"[{lbl}]: {err}")
    for n, ln, code in info:
        if code or REF_DEF.match(ln):
            continue
        line = strip_code(ln)
        for m in INLINE_LINK.finditer(line):
            bang, label, target = m.groups()
            t = target.strip("<>").strip()
            if bang:
                if not label.strip():
                    add(n, "warning", "image-no-alt", f"image without alt text: {t or '(empty)'}")
                if t:
                    err = check_target(t, base_dir, anchors) if exist else None
                    if err:
                        add(n, "error", "broken-link", f"image: {err}")
                else:
                    add(n, "error", "empty-link", "image with empty source")
                continue
            if not t or t == "#":
                add(n, "error", "empty-link", f"link '[{label}]' has an empty target")
                continue
            if not label.strip():
                add(n, "warning", "empty-link", f"link text is empty: ({t})")
            err = check_target(t, base_dir, anchors) if exist else None
            if err:
                add(n, "error", "broken-link", err)
        for m in REF_USE.finditer(INLINE_LINK.sub(lambda x: " " * len(x.group(0)), line)):
            lbl = (m.group(3) or m.group(2)).strip().lower()
            if lbl not in defs:
                add(n, "error", "undefined-reference", f"reference [{m.group(3) or m.group(2)}] has no definition")


def lint_text(text, base_dir=".", check_files=True):
    _slug_cache.clear()
    findings = []

    def add(line, sev, rule, msg):
        findings.append({"line": line, "severity": sev, "rule": rule, "message": msg})

    info, heads, anchors, unclosed = scan(text)
    for n in unclosed:
        add(n, "error", "unclosed-fence", "code fence is never closed")
    prev = None
    first_seen = {}
    for h in heads:
        if prev and h["level"] > prev["level"] + 1:
            add(h["line"], "warning", "heading-skip", f"H{prev['level']} (line {prev['line']}) jumps to H{h['level']}")
        key = (h["level"], h["title"].lower())
        if h["title"] and key in first_seen:
            add(h["line"], "warning", "duplicate-heading", f"'{h['title']}' repeats line {first_seen[key]}")
        else:
            first_seen.setdefault(key, h["line"])
        if not h["title"]:
            add(h["line"], "warning", "empty-heading", "heading has no text")
        prev = h
    lines = [x for x in info]
    for i, (n, ln, code) in enumerate(lines):
        if code:
            continue
        tw = len(ln) - len(ln.rstrip(" \t"))
        nxt_blank = i + 1 >= len(lines) or not lines[i + 1][1].strip()
        if tw and ln.strip() and not (tw == 2 and ln.endswith("  ") and not nxt_blank):
            add(n, "warning", "trailing-space", f"{tw} trailing whitespace character(s)")
        line = strip_code(ln)
        if not REF_DEF.match(ln):
            plain = INLINE_LINK.sub(" ", line)
            plain = re.sub(r"<https?://[^>]*>|\]:\s*\S+", " ", plain)
            for m in BARE_URL.finditer(plain):
                add(n, "info", "bare-url", f"bare URL (wrap in <> or [text](url)): {m.group(0)[:80]}")
        for m in TODO.finditer(line):
            add(n, "info", "todo", f"{m.group(1)} marker")
    lint_links(info, anchors, base_dir, add, check_files)
    findings.sort(key=lambda f: (f["line"], {"error": 0, "warning": 1, "info": 2}[f["severity"]]))
    return findings


def summarise(findings):
    counts = {"error": 0, "warning": 0, "info": 0}
    for f in findings:
        counts[f["severity"]] += 1
    return {"counts": counts, "total": len(findings), "findings": findings[:MAX_FINDINGS],
            "truncated": len(findings) > MAX_FINDINGS}


@s.tool("lint", "Lint Markdown text or a file: broken relative links and missing anchors, heading skips, duplicate headings, trailing spaces, "
        "unclosed code fences, empty links, images without alt text, bare URLs, TODO/FIXME markers. Findings have severity and line numbers. "
        "External http(s) links are NOT checked (no network). Relative links in inline text are resolved from the allowed folder root.",
        {"text": {"type": "string"}, "path": {"type": "string", "description": "Markdown file in the allowed folder; relative links resolve from its folder"},
         "check_links": {"type": "boolean", "description": "check that relative link targets and anchors exist (default true); empty links, alt text and references are always checked"}})
def lint(text=None, path=None, check_links=True):
    src = get_text(text, path)
    base = os.path.dirname(path) if path else "."
    return summarise(lint_text(src, base, bool(check_links)))


@s.tool("check_links_in_folder", "Check relative links and anchors in every Markdown file under a folder (bounded: max_files, 200 findings). Only link problems are reported.",
        {"folder": {"type": "string", "description": "folder inside the allowed root (default '.')"},
         "max_files": {"type": "integer", "description": "default 100, max 500"}})
def check_links_in_folder(folder=".", max_files=100):
    if not isinstance(max_files, int) or isinstance(max_files, bool) or max_files < 1:
        raise ValueError("max_files must be a positive integer")
    max_files = min(max_files, 500)
    if not os.path.isdir(safe_path(folder)):
        raise ValueError(f"not a folder: {folder}")
    out, checked, skipped, more = [], 0, 0, False
    for rel, _full in walk(folder):
        if not rel.lower().endswith(MD_EXT):
            continue
        if checked >= max_files:
            more = True
            break
        try:
            src = read_text(rel)
        except ValueError:
            skipped += 1
            continue
        checked += 1
        for f in lint_text(src, os.path.dirname(rel), True):
            if f["rule"] in ("broken-link", "empty-link", "undefined-reference"):
                out.append({"file": rel, **f})
    return {"files_checked": checked, "files_skipped_unreadable_or_too_large": skipped, "more_files_not_checked": more,
            "problem_count": len(out), "problems": out[:MAX_FINDINGS], "truncated": len(out) > MAX_FINDINGS}


if __name__ == "__main__":
    s.run()
