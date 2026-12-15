#!/usr/bin/env python3
"""MCP server: convert HTML to Markdown or plain text, strip tags, and extract the main article text (offline, no network)."""
import os, re, sys
from html.parser import HTMLParser
from urllib.parse import urljoin
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
from _sandbox import read_text

# Honest limits: a heuristic converter built on html.parser, not a browser. It does not run JavaScript,
# so content rendered client-side is missing. Never fetches anything (give it HTML you already have;
# base_url only resolves relative links). Tables become GFM tables (colspan padded, rowspan ignored,
# cell content flattened to one line); layout tables and nested tables are flattened to text.
# Noise removal (nav, footer, sidebar, cookie banners, ads, share bars) is a guess from tag, role,
# class and id names and can remove real content or keep junk: check important pages. Class/id rules
# never remove html, body, main or article. Whitespace-sensitive markup, MathML, SVG, video, forms
# and iframes are dropped. Output is capped at max_chars.

s = Server("html-to-markdown", "0.1.0")
sys.setrecursionlimit(4000)
MAX_CHARS = 2_000_000
MAX_DEPTH = 120
MAX_NODES = 300_000
VOID = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
REMOVE = {"script", "style", "noscript", "template", "svg", "math", "iframe", "canvas", "object", "embed", "head", "select", "button",
          "textarea", "dialog", "link", "meta", "title", "audio", "video", "map", "datalist", "option", "optgroup", "frameset", "applet"}
NOISE_TAGS = {"nav", "aside", "footer"}
NOISE_ROLES = {"navigation", "banner", "contentinfo", "complementary", "search"}
NOISE_TOKENS = {"nav", "navbar", "navigation", "sidebar", "footer", "cookie", "cookies", "consent", "advert", "ads", "ad", "adsbygoogle",
                "popup", "modal", "breadcrumb", "breadcrumbs", "share", "sharing", "social", "newsletter"}
NOISE_CLASS_TAGS = {"div", "section", "ul", "ol", "li", "span", "p", "form", "table"}
CONTAINERS = {"div", "section", "article", "main", "header", "footer", "nav", "aside", "figure", "figcaption", "details", "summary", "form",
              "fieldset", "address", "hgroup", "center", "body", "html", "li", "dd", "caption", "legend", "tbody", "thead", "tfoot", "tr", "td", "th",
              "menu", "dir", "search", "optgroup"}
SOFT_CONTAINERS = {"span", "font", "label", "small", "big"}  # inline tags that become containers when they hold blocks
BLOCK_TAGS = CONTAINERS | {"p", "ul", "ol", "dl", "dt", "pre", "blockquote", "hr", "table", "h1", "h2", "h3", "h4", "h5", "h6"}
HEADINGS = {f"h{i}" for i in range(1, 7)}
P_CLOSERS = BLOCK_TAGS - {"li", "dd", "td", "th", "tr", "tbody", "thead", "tfoot", "caption", "summary", "figcaption"}
IMPLIED = {"li": ({"li"}, {"ul", "ol", "menu"}), "dt": ({"dt", "dd"}, {"dl"}), "dd": ({"dt", "dd"}, {"dl"}),
           "td": ({"td", "th"}, {"tr", "table"}), "th": ({"td", "th"}, {"tr", "table"}),
           "tr": ({"tr", "td", "th"}, {"table", "tbody", "thead", "tfoot"}),
           "tbody": ({"tbody", "thead", "tfoot", "tr", "td", "th"}, {"table"}), "thead": ({"tbody", "thead", "tfoot", "tr", "td", "th"}, {"table"}),
           "tfoot": ({"tbody", "thead", "tfoot", "tr", "td", "th"}, {"table"})}
P_BOUNDARY = {"div", "li", "td", "th", "blockquote", "table", "body", "section", "article", "main", "ul", "ol", "button"}


class Node:
    __slots__ = ("tag", "attrs", "children", "parent")

    def __init__(self, tag, attrs=None, parent=None):
        self.tag, self.attrs, self.children, self.parent = tag, attrs or {}, [], parent


class Builder(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.root = Node("#root")
        self.cur = self.root
        self.depth = 0
        self.count = 0

    def _close_implied(self, tag):
        if tag in IMPLIED:
            closes, stop = IMPLIED[tag]
            n = self.cur
            while n is not self.root:
                if n.tag in closes:
                    self._pop_to(n.parent)
                    break
                if n.tag in stop:
                    break
                n = n.parent
        if tag in P_CLOSERS:
            n = self.cur
            while n is not self.root:
                if n.tag == "p":
                    self._pop_to(n.parent)
                    break
                if n.tag in P_BOUNDARY:
                    break
                n = n.parent

    def _pop_to(self, node):
        d, n = 0, self.cur
        while n is not node:
            n, d = n.parent, d + 1
        self.cur = node
        self.depth -= d

    def handle_starttag(self, tag, attrs):
        self._close_implied(tag)
        self.count += 1
        if self.count > MAX_NODES:
            raise ValueError("HTML too large or complex (too many elements)")
        node = Node(tag, {k: (v or "") for k, v in attrs}, self.cur)
        self.cur.children.append(node)
        if tag not in VOID:
            self.depth += 1
            if self.depth > MAX_DEPTH:
                raise ValueError(f"HTML nested too deeply (over {MAX_DEPTH} levels)")
            self.cur = node

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in VOID:
            self.handle_endtag(tag)

    def handle_endtag(self, tag):
        if tag in VOID:
            return
        n = self.cur
        while n is not self.root:
            if n.tag == tag:
                self._pop_to(n.parent)
                return
            n = n.parent

    def handle_data(self, data):
        ch = self.cur.children
        if ch and isinstance(ch[-1], str):
            ch[-1] += data
        else:
            ch.append(data)


def parse(html):
    b = Builder()
    b.feed(html)
    b.close()
    return b.root


def find_all(node, tag, out=None):
    out = [] if out is None else out
    for c in node.children:
        if not isinstance(c, str):
            if c.tag == tag:
                out.append(c)
            find_all(c, tag, out)
    return out


def raw_text(node):
    parts = []

    def walk(n):
        for c in n.children:
            if isinstance(c, str):
                parts.append(c)
            elif c.tag == "br":
                parts.append("\n")
            elif c.tag not in ("script", "style"):
                walk(c)
    walk(node)
    return "".join(parts)


def clean(t):
    return t.replace("\xa0", " ").replace("\x01", "").translate({0x200B: None, 0xFEFF: None, 0xAD: None, 0x200C: None, 0x200D: None})


class Conv:
    def __init__(self, base_url=None, images=True, strip_noise=True):
        self.base, self.images, self.strip_noise = base_url, images, strip_noise
        self.active = set()
        self._block = {}

    # ----- filtering -----
    def skip(self, n):
        t = n.tag
        if t in REMOVE:
            return True
        a = n.attrs
        if "hidden" in a or a.get("aria-hidden", "").lower() == "true":
            return True
        st = a.get("style", "").replace(" ", "").lower()
        if "display:none" in st or "visibility:hidden" in st:
            return True
        if not self.strip_noise or t in ("html", "body", "main", "article"):
            return False
        if t in NOISE_TAGS or a.get("role", "").lower() in NOISE_ROLES:
            return True
        if t == "header":
            p = n.parent
            while p is not None:
                if p.tag in ("article", "main"):
                    return False
                p = p.parent
            return True
        if t in NOISE_CLASS_TAGS:
            toks = set(re.split(r"[^a-z0-9]+", (a.get("class", "") + " " + a.get("id", "")).lower()))
            if toks & NOISE_TOKENS:
                return True
        return False

    def has_block(self, n):
        k = id(n)
        if k not in self._block:
            self._block[k] = any(not isinstance(c, str) and not self.skip(c) and (c.tag in BLOCK_TAGS or self.has_block(c)) for c in n.children)
        return self._block[k]

    def url(self, u):
        u = u.strip()
        if re.match(r"^\s*(javascript|vbscript|data):", u, re.I):
            return ""
        if self.base:
            u = urljoin(self.base, u)
        return u.replace(" ", "%20").replace("(", "%28").replace(")", "%29")

    # ----- inline -----
    @staticmethod
    def esc(t):
        t = t.replace("\\", "\\\\")
        t = re.sub(r"([*`\[\]])", r"\\\1", t)
        t = re.sub(r"<(?=[A-Za-z/!?])", r"\\<", t)
        t = re.sub(r"(?<![A-Za-z0-9])_|_(?![A-Za-z0-9])", r"\\_", t)
        return t.replace("~~", "\\~\\~")

    def inline(self, nodes):
        out = []
        for n in nodes:
            if isinstance(n, str):
                out.append(self.esc(clean(n)))
            else:
                out.append(self.inline_el(n))
        return "".join(out)

    def wrap(self, n, mark, name):
        if name in self.active:
            return self.inline(n.children)
        self.active.add(name)
        try:
            inner = self.inline(n.children)
        finally:
            self.active.discard(name)
        core = inner.strip(" \t\r\n")
        if not core or core == "\x01":
            return inner if inner.strip() == "" else core
        lead = " " if inner[:1].isspace() else ""
        trail = " " if inner[-1:].isspace() else ""
        return f"{lead}{mark}{core}{mark}{trail}"

    def inline_el(self, n):
        if self.skip(n):
            return ""
        t = n.tag
        if t == "br":
            return "\x01"
        if t in ("em", "i", "cite", "dfn", "var"):
            return self.wrap(n, "*", "em")
        if t in ("strong", "b"):
            return self.wrap(n, "**", "strong")
        if t in ("del", "s", "strike"):
            return self.wrap(n, "~~", "del")
        if t in ("code", "kbd", "samp", "tt"):
            c = re.sub(r"\s+", " ", clean(raw_text(n))).strip()
            if not c:
                return ""
            fence = "`" * (max((len(r) for r in re.findall(r"`+", c)), default=0) + 1)
            return f"{fence} {c} {fence}" if c.startswith("`") or c.endswith("`") else f"{fence}{c}{fence}"
        if t == "a":
            return self.link(n)
        if t == "img":
            return self.image(n)
        if t == "q":
            return '"' + self.inline(n.children).strip() + '"'
        if t == "hr":
            return " "
        if t in BLOCK_TAGS:
            return " " + self.inline(n.children) + " "
        return self.inline(n.children)

    def link(self, n):
        text = self.inline(n.children).strip()
        href = self.url(n.attrs.get("href", ""))
        label = re.sub(r"\s+", " ", clean(n.attrs.get("aria-label") or n.attrs.get("title") or "")).strip()
        if not text:
            text = self.esc(label)
        if not text:
            return ""
        if not href:
            return text
        title = n.attrs.get("title", "").strip()
        if text == self.esc(href) or text.replace("\\", "") == href:
            return f"<{href}>" if re.match(r"^[a-z][a-z0-9+.-]*:", href, re.I) else f"[{text}]({href})"
        tt = f' "{re.sub(chr(34), chr(39), re.sub(r"\s+", " ", clean(title)))}"' if title and title != text else ""
        return f"[{text}]({href}{tt})"

    def image(self, n):
        alt = re.sub(r"\s+", " ", clean(n.attrs.get("alt", ""))).strip()
        src = self.url(n.attrs.get("src") or n.attrs.get("data-src") or "")
        if not self.images or not src:
            return self.esc(alt)
        alt = re.sub(r"([\[\]\\])", r"\\\1", alt)
        return f"![{alt}]({src})"

    def finish(self, s, escape_start=True, br="  \n"):
        s = re.sub(r"[ \t\r\n\f\v]+", " ", s)
        s = re.sub(r" ?\x01[ \x01]*", "\x01", s).strip(" \x01")
        parts = s.split("\x01")
        if escape_start:
            parts = [self.esc_start(p.lstrip(" ") if i else p) for i, p in enumerate(parts)]
        return br.join(parts)

    @staticmethod
    def esc_start(line):
        line = re.sub(r"^(\s*)([#>+\-])(?=\s|$)", r"\1\\\2", line)
        line = re.sub(r"^(\s*)(\d+)([.)])(?=\s|$)", r"\1\2\\\3", line)
        return re.sub(r"^(\s*)([-=*_])(?=\2{2,}\s*$)", r"\1\\\2", line)

    # ----- blocks -----
    def blocks(self, nodes):
        out, buf = [], []

        def flush():
            if buf:
                txt = self.finish("".join(buf))
                buf.clear()
                if txt:
                    out.append(("p", txt))
        for n in nodes:
            if isinstance(n, str):
                buf.append(self.esc(clean(n)))
                continue
            if self.skip(n):
                continue
            t = n.tag
            if t in CONTAINERS or t == "dl" or (t in SOFT_CONTAINERS and self.has_block(n)):
                flush()
                if t in ("td", "th", "tr", "tbody", "thead", "tfoot"):
                    pass
                out.extend(self.blocks(n.children))
            elif t in HEADINGS:
                flush()
                txt = self.finish(self.inline(n.children), escape_start=False)
                if txt:
                    out.append(("p", "#" * int(t[1]) + " " + txt.replace("  \n", " ")))
            elif t == "p":
                flush()
                txt = self.finish(self.inline(n.children))
                if txt:
                    out.append(("p", txt))
            elif t == "dt":
                flush()
                txt = self.finish(self.inline(n.children), escape_start=False)
                if txt:
                    out.append(("p", f"**{txt}**"))
            elif t in ("ul", "ol"):
                flush()
                txt = self.list(n)
                if txt:
                    out.append(("list", txt))
            elif t == "pre":
                flush()
                out.append(("other", self.pre(n)))
            elif t == "blockquote":
                flush()
                inner = self.join(self.blocks(n.children))
                if inner:
                    out.append(("other", "\n".join("> " + l if l else ">" for l in inner.split("\n"))))
            elif t == "hr":
                flush()
                out.append(("other", "---"))
            elif t == "table":
                flush()
                txt = self.table(n)
                if txt:
                    out.append(("other", txt))
            else:
                buf.append(self.inline_el(n))
        flush()
        return [b for b in out if b[1].strip()]

    @staticmethod
    def join(blocks, tight=False):
        res = ""
        for i, (kind, txt) in enumerate(blocks):
            if i:
                res += "\n" if tight and kind == "list" and blocks[i - 1][0] == "p" else "\n\n"
            res += txt
        return res

    def list(self, n):
        ordered = n.tag == "ol"
        try:
            k = int(n.attrs.get("start", "1"))
        except ValueError:
            k = 1
        items, extra = [], []
        for c in n.children:
            if isinstance(c, str):
                if c.strip():
                    items.append([c])
            elif self.skip(c):
                continue
            elif c.tag == "li":
                items.append(c.children)
            elif c.tag in ("ul", "ol") and items:
                items[-1] = items[-1] + [c]
            else:
                items.append([c])
        rendered = []
        for ch in items:
            box = ""
            first = next((x for x in ch if not isinstance(x, str) or x.strip()), None)
            if first is not None and not isinstance(first, str) and first.tag == "input" and first.attrs.get("type", "").lower() == "checkbox":
                box = "[x] " if "checked" in first.attrs else "[ ] "
            bl = self.blocks(ch)
            if not bl:
                continue
            rendered.append((bl, box))
        loose = any(sum(1 for b in bl if b[0] != "list") > 1 for bl, _ in rendered)
        lines = []
        for bl, box in rendered:
            marker = f"{k}. " if ordered else "- "
            k += 1
            body = box + self.join(bl, tight=not loose)
            ls = body.split("\n")
            ind = " " * len(marker)
            lines.append(marker + ls[0] + "".join("\n" + (ind + l if l else "") for l in ls[1:]))
        return ("\n\n" if loose else "\n").join(lines)

    def pre(self, n):
        code = next((c for c in n.children if not isinstance(c, str) and c.tag == "code"), None)
        cls = (code.attrs.get("class", "") if code else "") + " " + n.attrs.get("class", "")
        m = re.search(r"(?:language|lang|highlight-source|brush:)[-\s]?([\w+#.-]+)", cls)
        lang = m.group(1) if m else ""
        body = clean(raw_text(n)).replace("\r\n", "\n")
        body = re.sub(r"^\n", "", body).rstrip()
        fence = "`" * max(3, max((len(r) for r in re.findall(r"`+", body)), default=0) + 1)
        return f"{fence}{lang}\n{body}\n{fence}"

    def cell(self, c):
        txt = self.finish(self.inline(c.children), escape_start=False, br="<br>")
        return txt.replace("|", "\\|")

    def table(self, n):
        inner = find_all(n, "table")
        layout = bool(inner) or n.attrs.get("role", "").lower() in ("presentation", "none")
        rows, caption = [], ""
        sections = []

        def collect(node):
            for c in node.children:
                if isinstance(c, str) or self.skip(c):
                    continue
                if c.tag == "tr":
                    rows.append((c, sections[-1] if sections else ""))
                elif c.tag in ("thead", "tbody", "tfoot"):
                    sections.append(c.tag)
                    collect(c)
                    sections.pop()
                elif c.tag == "caption":
                    nonlocal caption
                    caption = self.finish(self.inline(c.children), escape_start=False)
        collect(n)
        if layout:
            out = []
            for tr, _ in rows:
                for c in tr.children:
                    if not isinstance(c, str) and c.tag in ("td", "th") and not self.skip(c):
                        out.extend(self.blocks(c.children))
            return self.join(out)
        grid, header_flags = [], []
        for tr, sec in rows:
            cells, all_th = [], True
            for c in tr.children:
                if isinstance(c, str) or c.tag not in ("td", "th") or self.skip(c):
                    continue
                all_th = all_th and c.tag == "th"
                cells.append(self.cell(c))
                try:
                    span = min(int(c.attrs.get("colspan", "1")), 20)
                except ValueError:
                    span = 1
                cells.extend([""] * (span - 1))
            if cells:
                grid.append(cells)
                header_flags.append(all_th or sec == "thead")
        if not grid:
            return ""
        w = max(len(r) for r in grid)
        grid = [r + [""] * (w - len(r)) for r in grid]
        if header_flags[0]:
            head, body = grid[0], grid[1:]
        else:
            head, body = grid[0], grid[1:]  # GFM needs a header row: the first row is used
        wd = [max(3, *(len(r[i]) for r in grid)) for i in range(w)]
        fmt = lambda r: "| " + " | ".join(r[i].ljust(wd[i]) for i in range(w)) + " |"
        tbl = "\n".join([fmt(head), "| " + " | ".join("-" * wd[i] for i in range(w)) + " |"] + [fmt(r) for r in body])
        return (f"**{caption}**\n\n" if caption else "") + tbl

    # ----- plain text -----
    def plain(self, nodes):
        out = []
        self._plain(nodes, out)
        parts, brk = [], 0
        for x in out:  # ints are line breaks; adjacent ones merge into the larger
            if isinstance(x, int):
                brk = max(brk, x)
            else:
                if brk and parts:
                    parts.append("\n" * brk)
                brk = 0
                parts.append(x)
        t = "".join(parts)
        t = "\n".join(re.sub(r"[ \t]+", " ", l).strip() for l in t.split("\n"))
        return re.sub(r"\n{3,}", "\n\n", t).strip().replace("\x02", " ")

    def _plain(self, nodes, out):
        for n in nodes:
            if isinstance(n, str):
                out.append(re.sub(r"\s+", " ", clean(n)))
                continue
            if self.skip(n):
                continue
            t = n.tag
            if t == "br":
                out.append(1)
            elif t == "pre":
                body = clean(raw_text(n)).strip("\n").expandtabs(4)
                body = "\n".join(re.sub(r" {2,}|^ +", lambda m: "\x02" * len(m.group()), l) for l in body.split("\n"))
                out.extend([2, body, 2])
            elif t in ("li", "dd", "dt"):
                out.extend([1, "- " if t == "li" else ""])
                self._plain(n.children, out)
                out.append(1)
            elif t == "tr":
                out.append(1)
                self._plain(n.children, out)
                out.append(1)
            elif t in ("td", "th"):
                self._plain(n.children, out)
                out.append("\t")
            elif t in BLOCK_TAGS:
                out.append(2 if t not in ("ul", "ol") or n.parent is None or n.parent.tag not in ("li",) else 1)
                self._plain(n.children, out)
                out.append(2 if t not in ("ul", "ol") or n.parent is None or n.parent.tag not in ("li",) else 1)
            elif t == "img":
                alt = n.attrs.get("alt", "").strip()
                if alt and self.images:
                    out.append(alt)
            else:
                self._plain(n.children, out)


# ----- shared helpers for tools -----
def get_html(html, path):
    if (html is None) == (path is None):
        raise ValueError("give exactly one of 'html' or 'path'")
    if path is not None:
        return read_text(path)
    if not isinstance(html, str):
        raise ValueError("'html' must be a string")
    if len(html) > MAX_CHARS:
        raise ValueError(f"html too large (limit {MAX_CHARS} characters)")
    return html


def check_limit(max_chars):
    if isinstance(max_chars, bool) or not isinstance(max_chars, int) or not 100 <= max_chars <= 200_000:
        raise ValueError("max_chars must be an integer from 100 to 200000")
    return max_chars


def cap(text, limit):
    return text if len(text) <= limit else text[:limit].rstrip() + f"\n\n...[truncated, {len(text) - limit} more characters]"


def body_nodes(root):
    b = find_all(root, "body")
    return b[0].children if b else root.children


_PROP = {"html": {"type": "string", "description": "HTML text (give this or path)"},
         "path": {"type": "string", "description": "HTML file inside the allowed folder (MCP_ROOT)"},
         "max_chars": {"type": "integer", "description": "cap on output size (default 30000, max 200000)"}}


@s.tool("html_to_markdown", "Convert HTML to Markdown: headings, links, emphasis, nested lists, code, pre blocks (with language), blockquotes, simple tables, images with alt text. "
        "Drops script/style and, by default, nav/footer/sidebar/cookie-banner style noise (a heuristic). Offline: JavaScript is not run and nothing is fetched.",
        {**_PROP, "base_url": {"type": "string", "description": "optional http(s) URL used only to make relative links absolute"},
         "include_images": {"type": "boolean", "description": "default true"}, "strip_noise": {"type": "boolean", "description": "default true"}})
def html_to_markdown(html=None, path=None, base_url=None, include_images=True, strip_noise=True, max_chars=30000):
    check_limit(max_chars)
    if base_url is not None and not re.match(r"^https?://[^\s]+$", base_url):
        raise ValueError("base_url must be an http(s) URL")
    root = parse(get_html(html, path))
    c = Conv(base_url, bool(include_images), bool(strip_noise))
    md = c.join(c.blocks(body_nodes(root)))
    md = re.sub(r"\n{3,}", "\n\n", md).strip()
    return cap(md, max_chars) + ("\n" if md else "")


@s.tool("strip_tags", "Remove all HTML tags and return readable plain text (entities decoded; paragraphs, list items and line breaks kept as line breaks). script/style content is always dropped; set drop_noise to also remove nav/footer/sidebar-like blocks.",
        {**_PROP, "drop_noise": {"type": "boolean", "description": "default false"}})
def strip_tags(html=None, path=None, drop_noise=False, max_chars=30000):
    check_limit(max_chars)
    root = parse(get_html(html, path))
    c = Conv(None, True, bool(drop_noise))
    return cap(c.plain(body_nodes(root)), max_chars)


def measure(node, memo, skipper):
    """(text_length, link_text_length) for a node, memoised."""
    k = id(node)
    if k in memo:
        return memo[k]
    tl = ll = 0
    for c in node.children:
        if isinstance(c, str):
            tl += len(c.strip()) if c.strip() else 0
        elif not skipper(c):
            a, b = measure(c, memo, skipper)
            tl += a
            ll += b if c.tag != "a" else a
    memo[k] = (tl, ll)
    return memo[k]


@s.tool("extract_main_text", "Heuristically extract the main readable text of a page: the biggest <article>, else <main>/role=main, else the block with the densest paragraph text and lowest link density. "
        "Returns title, method used and plain text. A guess: listing pages, forums and JavaScript-rendered pages may give poor results.",
        _PROP)
def extract_main_text(html=None, path=None, max_chars=30000):
    check_limit(max_chars)
    root = parse(get_html(html, path))
    c = Conv(None, False, True)
    memo = {}
    ms = lambda n: measure(n, memo, c.skip)

    def visible(tag):
        out, stack = [], list(root.children)
        while stack:
            n = stack.pop()
            if isinstance(n, str) or (c.skip(n) and n.tag not in ("html", "body")):
                continue
            if n.tag == tag:
                out.append(n)
            stack.extend(n.children)
        return out
    tnodes = find_all(root, "title")
    title = re.sub(r"\s+", " ", clean(raw_text(tnodes[0]))).strip() if tnodes else ""
    if not title:
        h1 = find_all(root, "h1")
        title = re.sub(r"\s+", " ", clean(raw_text(h1[0]))).strip() if h1 else ""
    method, best = None, None
    arts = [a for a in visible("article") if ms(a)[0] >= 200]
    if arts:
        method, best = "article", max(arts, key=lambda a: ms(a)[0])
    if best is None:
        mains = [m for m in visible("main")] + [d for d in visible("div") + visible("section") if d.attrs.get("role", "").lower() == "main"]
        mains = [m for m in mains if ms(m)[0] >= 100]
        if mains:
            method, best = "main", max(mains, key=lambda a: ms(a)[0])
    if best is None:
        score = {}
        cands = {"div", "section", "article", "main", "td", "body", "blockquote"}
        for p in visible("p") + visible("pre"):
            tl = ms(p)[0]
            if tl < 25:
                continue
            raw = clean(raw_text(p))
            pts = 1 + min(tl // 100, 3) + raw.count(",")
            a, depth = p.parent, 0
            while a is not None and a.tag not in cands:
                a = a.parent
            if a is not None:
                score[id(a)] = score.get(id(a), 0) + pts
                node_map = a
                g = a.parent
                while g is not None and g.tag not in cands:
                    g = g.parent
                if g is not None:
                    score[id(g)] = score.get(id(g), 0) + pts / 2
                    score.setdefault(("n", id(g)), g)
                score.setdefault(("n", id(a)), node_map)
        ranked = []
        for k, v in score.items():
            if isinstance(k, tuple):
                continue
            node = score[("n", k)]
            tl, ll = ms(node)
            ranked.append((v * (1 - (ll / tl if tl else 1)), node))
        if ranked:
            method, best = "densest-block", max(ranked, key=lambda x: x[0])[1]
    if best is None:
        bodies = find_all(root, "body")
        best, method = (bodies[0] if bodies else root), "whole-document"
    text = c.plain([best] if best.tag not in ("body", "#root") else best.children)
    return {"title": title, "method": method, "characters": len(text), "text": cap(text, max_chars)}


if __name__ == "__main__":
    s.run()
