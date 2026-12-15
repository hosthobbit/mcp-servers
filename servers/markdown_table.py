#!/usr/bin/env python3
"""MCP server: convert between CSV, JSON and Markdown tables; tidy, sort and transpose GFM tables."""
import csv, io, json, os, re, sys, unicodedata
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
from _sandbox import read_text

# Limits: GitHub-flavoured pipe tables only (no multi-line cells, no colspan). Newlines inside a cell
# become <br> and back. Cells are treated as strings; table_to_json only guesses numbers if asked.
# Pipes inside cells are written as \| and un-escaped on the way out; a pipe inside `code` still
# needs the backslash in GFM, so we always escape. Column width uses East Asian width (emoji may misalign).

s = Server("markdown-table", "0.1.0")
MAX_CHARS = 2_000_000
MAX_ROWS, MAX_COLS = 5000, 100
DELIM_CELL = re.compile(r"^:?-+:?$")


def get_text(text, path, name="table"):
    if (text is None) == (path is None):
        raise ValueError(f"give exactly one of '{name}' or 'path'")
    if path is not None:
        return read_text(path)
    if not isinstance(text, str):
        raise ValueError(f"'{name}' must be a string")
    if len(text) > MAX_CHARS:
        raise ValueError(f"input too large (limit {MAX_CHARS} characters)")
    return text


def width(t):
    return sum(2 if unicodedata.east_asian_width(c) in "WF" else (0 if unicodedata.combining(c) else 1) for c in t)


def esc(cell):
    c = "" if cell is None else str(cell)
    c = c.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "<br>")
    return c.replace("|", "\\|")


def unesc(cell):
    return re.sub(r"<br\s*/?>", "\n", cell.replace("\\|", "|"), flags=re.I)


def split_row(line):
    """Split a pipe row into cells on unescaped pipes; drop one leading and one trailing pipe."""
    t = line.strip()
    cells, cur, i = [], [], 0
    while i < len(t):
        ch = t[i]
        if ch == "\\" and i + 1 < len(t) and t[i + 1] == "|":
            cur.append("\\|")
            i += 2
            continue
        if ch == "|":
            cells.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
        i += 1
    cells.append("".join(cur))
    if t.startswith("|"):
        cells = cells[1:]
    if t.endswith("|") and not t.endswith("\\|") and cells:
        cells = cells[:-1]
    return [c.strip() for c in cells]


def is_delim(line):
    if "-" not in line or "|" not in line and not re.match(r"^\s*:?-+:?\s*$", line):
        return False
    cells = split_row(line)
    return bool(cells) and all(DELIM_CELL.match(c) for c in cells)


def aligns_of(delim_cells):
    out = []
    for c in delim_cells:
        l, r = c.startswith(":"), c.endswith(":")
        out.append("center" if l and r else "right" if r else "left" if l else "none")
    return out


def parse_table(src):
    """First table in src -> (header, rows, aligns). Tolerates a missing delimiter row."""
    lines = [l for l in src.splitlines() if l.strip()]
    lines = [l for l in lines if "|" in l or is_delim(l)]
    if not lines:
        raise ValueError("no table found (expected lines containing |)")
    header = split_row(lines[0])
    body = lines[1:]
    aligns = None
    if body and is_delim(body[0]):
        aligns = aligns_of(split_row(body[0]))
        body = body[1:]
    rows = [split_row(l) for l in body if not is_delim(l)]
    return normalise(header, rows, aligns)


def normalise(header, rows, aligns=None):
    n = max([len(header)] + [len(r) for r in rows])
    if n > MAX_COLS:
        raise ValueError(f"too many columns (limit {MAX_COLS})")
    if len(rows) > MAX_ROWS:
        raise ValueError(f"too many rows (limit {MAX_ROWS})")
    pad = lambda r: list(r) + [""] * (n - len(r))
    al = list(aligns or []) + ["none"] * n
    return pad(header), [pad(r) for r in rows], al[:n]


def render(header, rows, aligns=None, align_override=None):
    """Header/rows hold already-escaped cell text. Returns padded GFM."""
    n = len(header)
    al = [(align_override[i] if align_override and i < len(align_override) else (aligns[i] if aligns and i < len(aligns) else "none")) for i in range(n)]
    wd = [max(3, width(header[i]), *(width(r[i]) for r in rows)) if rows else max(3, width(header[i])) for i in range(n)]

    def cell(t, i):
        gap = wd[i] - width(t)
        if al[i] == "right":
            return " " * gap + t
        if al[i] == "center":
            return " " * (gap // 2) + t + " " * (gap - gap // 2)
        return t + " " * gap

    def delim(i):
        w = wd[i]
        return {"left": ":" + "-" * (w - 1), "right": "-" * (w - 1) + ":", "center": ":" + "-" * (w - 2) + ":", "none": "-" * w}[al[i]]
    out = ["| " + " | ".join(cell(header[i], i) for i in range(n)) + " |",
           "| " + " | ".join(delim(i) for i in range(n)) + " |"]
    out += ["| " + " | ".join(cell(r[i], i) for i in range(n)) + " |" for r in rows]
    return "\n".join(out)


def parse_aligns(align, n):
    if align is None:
        return None
    items = list(align) if isinstance(align, list) else [a.strip() for a in str(align).split(",")]
    ok = {"left": "left", "right": "right", "center": "center", "none": "none", "l": "left", "r": "right", "c": "center", "": "none"}
    out = []
    for a in items:
        a = str(a).strip().lower()
        if a not in ok:
            raise ValueError(f"bad alignment '{a}' (use left, right, center or none)")
        out.append(ok[a])
    return out


def from_grid(grid, header=True, align=None):
    grid = [[("" if c is None else str(c)) for c in r] for r in grid]
    if not grid:
        raise ValueError("no rows")
    if header:
        h, rows = grid[0], grid[1:]
    else:
        h, rows = [""] * max(len(r) for r in grid), grid
    h, rows, _ = normalise(h, rows)
    return render([esc(c) for c in h], [[esc(c) for c in r] for r in rows], None, parse_aligns(align, len(h)))


def table_cells(src):
    h, rows, al = parse_table(src)
    return [unesc(c) for c in h], [[unesc(c) for c in r] for r in rows], al


_T = {"table": {"type": "string", "description": "Markdown table (give this or path)"},
      "path": {"type": "string", "description": "file in the allowed folder (MCP_ROOT)"}}
_AL = {"type": "string", "description": "per-column alignment, comma separated: left,right,center,none"}


@s.tool("csv_to_table", "Convert CSV text (or a CSV file) to a Markdown table. Pipes are escaped, newlines in cells become <br>, ragged rows are padded.",
        {"csv": {"type": "string"}, "path": {"type": "string"}, "delimiter": {"type": "string", "description": "default ','; use '\\t' for TSV"},
         "header": {"type": "boolean", "description": "first row is the header (default true)"}, "align": _AL}, [])
def csv_to_table(csv=None, path=None, delimiter=",", header=True, align=None):
    src = get_text(csv, path, "csv")
    d = "\t" if delimiter in ("\\t", "tab") else delimiter
    if len(d) != 1:
        raise ValueError("delimiter must be a single character")
    import csv as _csv
    try:
        grid = list(_csv.reader(io.StringIO(src), delimiter=d))
    except _csv.Error as e:
        raise ValueError(f"bad CSV: {e}")
    grid = [r for r in grid if r]
    if not grid:
        raise ValueError("CSV has no rows")
    return from_grid(grid, header, align)


def cellstr(v):
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (dict, list)):
        return json.dumps(v, ensure_ascii=False, separators=(",", ":"))
    return str(v)


@s.tool("json_to_table", "Convert JSON to a Markdown table: an array of objects (columns = union of keys in first-seen order), an array of arrays, or a flat object (key/value table). Nested values are written as compact JSON.",
        {"json_text": {"type": "string"}, "path": {"type": "string"}, "align": _AL}, [])
def json_to_table(json_text=None, path=None, align=None):
    src = get_text(json_text, path, "json_text")
    try:
        v = json.loads(src)
    except json.JSONDecodeError as e:
        raise ValueError(f"bad JSON: {e}")
    if isinstance(v, dict):
        grid = [["key", "value"]] + [[k, cellstr(x)] for k, x in v.items()]
    elif isinstance(v, list) and v and all(isinstance(r, dict) for r in v):
        cols = []
        for r in v:
            for k in r:
                if k not in cols:
                    cols.append(k)
        grid = [cols] + [[cellstr(r.get(k)) for k in cols] for r in v]
    elif isinstance(v, list) and v and all(isinstance(r, list) for r in v):
        grid = [[cellstr(c) for c in r] for r in v]
    elif isinstance(v, list) and v:
        grid = [["value"]] + [[cellstr(x)] for x in v]
    else:
        raise ValueError("JSON must be a non-empty array or an object")
    return from_grid(grid, True, align)


@s.tool("table_to_csv", "Convert a Markdown table to CSV text (escaped pipes restored, <br> becomes a newline inside quoted cells).",
        {**_T, "delimiter": {"type": "string", "description": "default ','"}}, [])
def table_to_csv(table=None, path=None, delimiter=","):
    if len(delimiter) != 1:
        raise ValueError("delimiter must be a single character")
    h, rows, _ = table_cells(get_text(table, path))
    buf = io.StringIO()
    w = csv.writer(buf, delimiter=delimiter, lineterminator="\n")
    w.writerow(h)
    w.writerows(rows)
    return buf.getvalue()


def infer(v):
    t = v.strip()
    if re.fullmatch(r"-?\d+", t) and len(t) < 16:
        return int(t)
    if re.fullmatch(r"-?\d*\.\d+|-?\d+\.\d*", t) and t not in ("-.", ".", "-"):
        return float(t)
    if t in ("true", "false"):
        return t == "true"
    return v


@s.tool("table_to_json", "Convert a Markdown table to JSON: list of objects keyed by header (duplicate or empty headers are made unique), or list of arrays. Values stay strings unless infer_types is true.",
        {**_T, "mode": {"type": "string", "enum": ["objects", "arrays"]}, "infer_types": {"type": "boolean"}}, [])
def table_to_json(table=None, path=None, mode="objects", infer_types=False):
    if mode not in ("objects", "arrays"):
        raise ValueError("mode must be 'objects' or 'arrays'")
    h, rows, _ = table_cells(get_text(table, path))
    conv = (lambda x: infer(x)) if infer_types else (lambda x: x)
    if mode == "arrays":
        return [h] + [[conv(c) for c in r] for r in rows]
    keys, seen = [], {}
    for i, k in enumerate(h):
        k = k or f"column_{i + 1}"
        if k in seen:
            seen[k] += 1
            k = f"{k}_{seen[k]}"
        seen.setdefault(k, 1)
        keys.append(k)
    return [{k: conv(c) for k, c in zip(keys, r)} for r in rows]


def is_table_start(lines, i):
    return i + 1 < len(lines) and "|" in lines[i] and "|" in lines[i + 1] and is_delim(lines[i + 1])


@s.tool("format_table", "Tidy messy Markdown tables: pad columns to equal width, normalise the delimiter row, fix ragged rows, keep or override alignment. "
        "Reformats every table in the text and leaves other text (and code fences) alone; if the input is only pipe rows with no delimiter row, the first row is taken as the header.",
        {**_T, "align": _AL}, [])
def format_table(table=None, path=None, align=None):
    src = get_text(table, path)
    ov = parse_aligns(align, 0)
    lines = src.splitlines()
    out, i, fence, found = [], 0, None, False
    while i < len(lines):
        ln = lines[i]
        f = re.match(r"^ {0,3}(`{3,}|~{3,})", ln)
        if f:
            if fence is None:
                fence = f.group(1)[0]
            elif f.group(1)[0] == fence:
                fence = None
        if fence is None and is_table_start(lines, i):
            j = i + 2
            while j < len(lines) and lines[j].strip() and "|" in lines[j]:
                j += 1
            h, rows, al = normalise(split_row(lines[i]), [split_row(l) for l in lines[i + 2:j]], aligns_of(split_row(lines[i + 1])))
            out.append(render(h, rows, al, ov))
            found, i = True, j
            continue
        out.append(ln)
        i += 1
    if not found:
        pipes = [l for l in lines if l.strip()]
        if pipes and all("|" in l or is_delim(l) for l in pipes):
            h, rows, al = parse_table(src)
            return render(h, rows, al, ov)
        raise ValueError("no table found")
    return "\n".join(out) + ("\n" if src.endswith("\n") else "")


def to_num(v):
    t = re.sub(r"[£$€,\s%]", "", v)
    try:
        return float(t)
    except ValueError:
        return None


@s.tool("sort_by_column", "Sort a Markdown table's rows by a column (name or 1-based number). Numeric if every non-empty cell is a number (currency symbols, commas and % ignored), else case-insensitive text. Stable; empty cells last. Returns the table.",
        {**_T, "column": {"type": ["string", "integer"], "description": "header name or 1-based index"},
         "descending": {"type": "boolean"}, "numeric": {"type": "boolean", "description": "force numeric (true) or text (false); default auto"}}, ["column"])
def sort_by_column(column, table=None, path=None, descending=False, numeric=None):
    h, rows, al = parse_table(get_text(table, path))
    plain = [unesc(c) for c in h]
    if isinstance(column, bool) or not isinstance(column, (int, str)):
        raise ValueError("column must be a name or a 1-based number")
    idx = None
    if isinstance(column, str):
        hits = [i for i, c in enumerate(plain) if c.strip().lower() == column.strip().lower()]
        if hits:
            idx = hits[0]
        elif column.strip().isdigit():
            column = int(column)
        else:
            raise ValueError(f"no column named '{column}' (have: {', '.join(plain)})")
    if idx is None:
        idx = column - 1
        if not 0 <= idx < len(h):
            raise ValueError(f"column {column} out of range (table has {len(h)} columns)")
    vals = [unesc(r[idx]).strip() for r in rows]
    nonempty = [v for v in vals if v]
    nums = [to_num(v) for v in nonempty]
    use_num = numeric if numeric is not None else bool(nonempty) and all(n is not None for n in nums)
    if use_num and any(n is None for n in nums):
        raise ValueError("numeric sort requested but some cells are not numbers")
    key = (lambda r: to_num(unesc(r[idx])) ) if use_num else (lambda r: unesc(r[idx]).strip().lower())
    full = [r for r in rows if unesc(r[idx]).strip()]
    blanks = [r for r in rows if not unesc(r[idx]).strip()]
    full.sort(key=key, reverse=bool(descending))
    return render(h, full + blanks, al)


@s.tool("transpose", "Swap rows and columns of a Markdown table (header row included as data; the first source column becomes the new header).",
        _T, [])
def transpose(table=None, path=None):
    h, rows, _ = parse_table(get_text(table, path))
    grid = [h] + rows
    t = [list(c) for c in zip(*grid)]
    nh, nrows, _ = normalise(t[0], t[1:])
    return render(nh, nrows)


if __name__ == "__main__":
    s.run()
