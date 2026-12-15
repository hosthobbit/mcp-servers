#!/usr/bin/env python3
"""MCP server: profile, dedupe, filter, summarise and convert CSV/TSV data (inline text or sandboxed file).

Limits: files up to 2 MB and 100,000 data rows are read (more is reported as truncated); everything is held
as text, types are guessed from the values; filters are simple 'column op value' conditions (no expressions,
no eval); numbers are parsed leniently (currency signs and thousands commas stripped, no locale decimal commas);
returned rows are capped, so use the counts and stats rather than expecting the whole table back."""
import csv, io, json, os, re, statistics, sys
from collections import Counter
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _sandbox

s = Server("csv-tools", "0.1.0")
MAX_ROWS = 100000
MAX_TEXT = 2 * 1024 * 1024
OUT_ROWS = 100
NULLS = {"", "na", "n/a", "null", "none", "nan", "-", "--", "nil", "#n/a"}
TRUE_FALSE = {"true", "false", "yes", "no", "y", "n"}
DATE_RX = re.compile(r"^\d{4}-\d\d-\d\d([T ]\d\d:\d\d(:\d\d(\.\d+)?)?(Z|[+-]\d\d:?\d\d)?)?$")
INT_RX = re.compile(r"^[+-]?\d+$")

TEXT = {"type": "string", "description": "Inline CSV text"}
PATH = {"type": "string", "description": "Or a file path inside the allowed folder (MCP_ROOT)"}
DELIM = {"type": "string", "description": "Delimiter (one character, or 'tab'); auto-detected if omitted"}
HEAD = {"type": "boolean", "description": "First row is a header (default true)"}
COMMON = {"text": TEXT, "path": PATH, "delimiter": DELIM, "has_header": HEAD}


def _src(text, path):
    if text is not None and path:
        raise ValueError("give text or path, not both")
    if path:
        return _sandbox.read_text(path)
    if text is None:
        raise ValueError("provide text or path")
    if len(text) > MAX_TEXT:
        raise ValueError(f"text too large (limit {MAX_TEXT} characters)")
    return text


def sniff(sample):
    """Return (delimiter, scores). Picks the candidate with a consistent, >1 column count across lines."""
    lines = [l for l in sample.splitlines() if l.strip()][:50]
    best, scores = None, {}
    for d in [",", ";", "\t", "|"]:
        try:
            counts = [len(r) for r in csv.reader(lines, delimiter=d)]
        except csv.Error:
            continue
        if not counts or max(counts) < 2:
            continue
        mode = Counter(counts).most_common(1)[0]
        consistency = mode[1] / len(counts)
        scores[d] = round(consistency * (1 if mode[0] > 1 else 0), 2)
        key = (consistency, mode[0])
        if best is None or key > best[0]:
            best = (key, d)
    return (best[1] if best else ","), scores


def _delim(d, raw):
    if d is None or d == "":
        return sniff(raw[:20000])[0]
    d = "\t" if d.lower() in ("tab", "\\t") else d
    if len(d) != 1:
        raise ValueError("delimiter must be a single character (or 'tab')")
    return d


def load(text, path, delimiter=None, has_header=True):
    """Return (headers, rows, info). Rows are lists padded/truncated to the header width."""
    raw = _src(text, path).lstrip("\ufeff")
    d = _delim(delimiter, raw)
    try:
        rd = csv.reader(io.StringIO(raw, newline=""), delimiter=d)
        allrows, truncated = [], False
        for r in rd:
            if not r or all(c == "" for c in r):
                continue
            if len(allrows) > MAX_ROWS:
                truncated = True
                break
            allrows.append(r)
    except csv.Error as e:
        raise ValueError(f"CSV parse error: {e}")
    if not allrows:
        raise ValueError("no rows found")
    width = max(len(r) for r in allrows)
    if has_header:
        head, body = allrows[0], allrows[1:]
        head = head + [""] * (width - len(head))
    else:
        head, body = [], allrows
    seen, names = Counter(), []
    for i, h in enumerate(head or [""] * width):
        h = h.strip() or f"col{i + 1}"
        seen[h] += 1
        names.append(h if seen[h] == 1 else f"{h}_{seen[h]}")
    ragged = sum(1 for r in body if len(r) != width)
    rows = [(r + [""] * (width - len(r)))[:width] for r in body]
    return names, rows, {"delimiter": d if d != "\t" else "tab", "rows": len(rows), "columns": width, "ragged_rows": ragged,
                         "input_truncated": truncated}


def num(v):
    """Parse a lenient number, or return None."""
    v = v.strip().replace(",", "").lstrip("£$€").rstrip("%").strip()
    if not v or v.lower() in ("nan", "inf", "-inf", "infinity", "+inf"):
        return None
    try:
        return float(v)
    except ValueError:
        return None


def is_null(v):
    return v.strip().lower() in NULLS


def col_type(vals):
    vals = [v.strip() for v in vals if not is_null(v)]
    if not vals:
        return "empty"
    if all(INT_RX.match(v) for v in vals):
        return "integer"
    if all(num(v) is not None for v in vals):
        return "number"
    if all(v.lower() in TRUE_FALSE for v in vals):
        return "boolean"
    if all(DATE_RX.match(v) for v in vals):
        return "date"
    return "string"


def _cols(names, wanted):
    if not wanted:
        raise ValueError("columns required")
    out = []
    for w in wanted:
        if w in names:
            out.append(names.index(w))
        else:
            raise ValueError(f"unknown column {w!r}; columns are {names[:30]}")
    return out


def to_csv(names, rows, d=","):
    b = io.StringIO()
    w = csv.writer(b, delimiter=d, lineterminator="\n")
    w.writerow(names)
    w.writerows(rows)
    return b.getvalue()


def _cap(n, default=OUT_ROWS, hard=1000):
    n = default if n is None else int(n)
    if n < 1:
        raise ValueError("max_rows must be at least 1")
    return min(n, hard)


@s.tool("detect_delimiter", "Guess the delimiter (comma, semicolon, tab, pipe) and report rows/columns and header guess.",
        {"text": TEXT, "path": PATH})
def detect_delimiter(text=None, path=None):
    raw = _src(text, path).lstrip("\ufeff")
    d, scores = sniff(raw[:20000])
    names, rows, info = load(raw, None, d, True)
    first = [c for c in csv.reader(io.StringIO(raw.splitlines()[0]), delimiter=d)][0] if raw.strip() else []
    header_guess = bool(first) and all(num(c) is None for c in first) and bool(rows)
    return {"delimiter": "tab" if d == "\t" else d, "consistency_scores": scores, "columns": info["columns"],
            "rows_excluding_first": info["rows"], "first_row_looks_like_header": header_guess,
            "note": "Guess only; pass delimiter explicitly if it is wrong."}


@s.tool("profile", "Profile a CSV: per column guessed type, null count, unique count, min/max, top sample values.", COMMON)
def profile(text=None, path=None, delimiter=None, has_header=True):
    names, rows, info = load(text, path, delimiter, has_header)
    cols = []
    for i, n in enumerate(names[:100]):
        vals = [r[i] for r in rows]
        nonnull = [v for v in vals if not is_null(v)]
        t = col_type(vals)
        c = {"name": n, "type": t, "nulls": len(vals) - len(nonnull), "unique": len(set(nonnull)),
             "samples": [{"value": v[:60], "count": k} for v, k in Counter(nonnull).most_common(5)]}
        if t in ("integer", "number"):
            nums = [num(v) for v in nonnull]
            c["min"], c["max"] = min(nums), max(nums)
        elif t == "string" and nonnull:
            c["max_length"] = max(len(v) for v in nonnull)
        cols.append(c)
    return {**info, "columns_profile": cols, "columns_truncated": len(names) > 100,
            "duplicate_rows": len(rows) - len({tuple(r) for r in rows})}


@s.tool("dedupe", "Remove duplicate rows (keeping the first), by chosen columns or whole row. Returns counts and the first rows of the cleaned CSV.",
        {**COMMON, "by": {"type": "array", "items": {"type": "string"}, "description": "Column names; omit for whole-row"},
         "ignore_case": {"type": "boolean"}, "max_rows": {"type": "integer", "description": "Rows of output to return (default 100, max 1000)"}})
def dedupe(text=None, path=None, delimiter=None, has_header=True, by=None, ignore_case=False, max_rows=None):
    names, rows, info = load(text, path, delimiter, has_header)
    idx = _cols(names, by) if by else list(range(len(names)))
    seen, kept, dup_keys = set(), [], Counter()
    for r in rows:
        k = tuple((r[i].strip().lower() if ignore_case else r[i].strip()) for i in idx)
        if k in seen:
            dup_keys[k] += 1
            continue
        seen.add(k)
        kept.append(r)
    cap = _cap(max_rows)
    return {"rows_in": len(rows), "rows_out": len(kept), "removed": len(rows) - len(kept),
            "most_duplicated": [{"key": list(k), "extra_copies": v} for k, v in dup_keys.most_common(5)],
            "output_truncated": len(kept) > cap, "csv": to_csv(names, kept[:cap])}


OPS = ["is not empty", "is empty", "startswith", "endswith", "contains", "==", "!=", ">=", "<=", ">", "<", "="]


def parse_condition(cond, names):
    c = cond.strip()
    for n in sorted(names, key=len, reverse=True):
        for form in (n, '"' + n + '"', "'" + n + "'"):
            if c.startswith(form):
                rest = c[len(form):].strip()
                for op in OPS:
                    if rest.lower().startswith(op) and (op[0] in "=!<>" or rest[len(op):len(op) + 1] in ("", " ")):
                        val = rest[len(op):].strip()
                        if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
                            val = val[1:-1]
                        return names.index(n), ("==" if op == "=" else op), val
    raise ValueError(f"cannot parse condition {cond!r}; use: <column> <op> <value> with op one of {', '.join(OPS)}")


def test_cell(cell, op, val, ic):
    cs = cell.strip()
    if op == "is empty":
        return is_null(cs)
    if op == "is not empty":
        return not is_null(cs)
    a, b = (cs.lower(), val.lower()) if ic else (cs, val)
    if op in ("contains", "startswith", "endswith"):
        return (val in cs if not ic else b in a) if op == "contains" else getattr(a, op)(b)
    na, nb = num(cs), num(val)
    if na is not None and nb is not None:
        a, b = na, nb
    elif op in (">", "<", ">=", "<=") and (na is None) != (nb is None):
        return False
    return {"==": a == b, "!=": a != b, ">": a > b, "<": a < b, ">=": a >= b, "<=": a <= b}[op]


@s.tool("filter_rows", "Keep rows matching simple conditions like 'age > 30', 'city == London', 'name contains smith', 'email is not empty'. No expressions or code are evaluated.",
        {**COMMON, "conditions": {"type": "array", "items": {"type": "string"}}, "match": {"type": "string", "enum": ["all", "any"]},
         "ignore_case": {"type": "boolean"}, "max_rows": {"type": "integer"}}, ["conditions"])
def filter_rows(conditions, text=None, path=None, delimiter=None, has_header=True, match="all", ignore_case=False, max_rows=None):
    if not conditions or not isinstance(conditions, list):
        raise ValueError("conditions must be a non-empty list of strings")
    if match not in ("all", "any"):
        raise ValueError("match must be 'all' or 'any'")
    names, rows, info = load(text, path, delimiter, has_header)
    parsed = [parse_condition(c, names) for c in conditions]
    agg = all if match == "all" else any
    hits = [r for r in rows if agg(test_cell(r[i], op, v, ignore_case) for i, op, v in parsed)]
    cap = _cap(max_rows)
    return {"rows_in": len(rows), "rows_matched": len(hits), "output_truncated": len(hits) > cap, "csv": to_csv(names, hits[:cap])}


@s.tool("column_stats", "Numeric stats (count, missing, sum, mean, median, stdev, min, max, quartiles) for chosen or all numeric columns.",
        {**COMMON, "columns": {"type": "array", "items": {"type": "string"}}})
def column_stats(text=None, path=None, delimiter=None, has_header=True, columns=None):
    names, rows, info = load(text, path, delimiter, has_header)
    idx = _cols(names, columns) if columns else [i for i in range(len(names)) if col_type([r[i] for r in rows]) in ("integer", "number")]
    out = {}
    for i in idx[:100]:
        raw = [r[i] for r in rows]
        nums = [x for x in (num(v) for v in raw if not is_null(v)) if x is not None]
        missing = sum(1 for v in raw if is_null(v))
        st = {"count": len(nums), "missing": missing, "non_numeric": len(raw) - missing - len(nums)}
        if nums:
            st.update(sum=round(sum(nums), 10), mean=statistics.fmean(nums), median=statistics.median(nums), min=min(nums), max=max(nums))
            if len(nums) > 1:
                st["stdev"] = statistics.stdev(nums)
                q = statistics.quantiles(nums, n=4, method="inclusive")
                st["q1"], st["q3"] = q[0], q[2]
        out[names[i]] = st
    return {"rows": info["rows"], "stats": out, "note": "Numbers parsed leniently: currency signs, % and thousands commas stripped."}


def _typed(v, t):
    if is_null(v):
        return None
    if t == "integer":
        return int(v.strip())
    if t == "number":
        return num(v)
    if t == "boolean":
        return v.strip().lower() in ("true", "yes", "y")
    return v


@s.tool("to_json", "Convert CSV rows to a JSON array of objects (types guessed unless infer_types is false; empty cells become null when typed).",
        {**COMMON, "infer_types": {"type": "boolean"}, "max_rows": {"type": "integer"}})
def to_json(text=None, path=None, delimiter=None, has_header=True, infer_types=True, max_rows=None):
    names, rows, info = load(text, path, delimiter, has_header)
    types = [col_type([r[i] for r in rows]) if infer_types else "string" for i in range(len(names))]
    cap = _cap(max_rows)
    recs = [{n: _typed(r[i], types[i]) for i, n in enumerate(names)} for r in rows[:cap]]
    return {"total_rows": len(rows), "returned": len(recs), "truncated": len(rows) > cap, "types": dict(zip(names, types)), "records": recs}


@s.tool("to_markdown_table", "Render CSV as a Markdown table (pipes and newlines in cells are escaped).",
        {**COMMON, "max_rows": {"type": "integer", "description": "default 50"}})
def to_markdown_table(text=None, path=None, delimiter=None, has_header=True, max_rows=None):
    names, rows, info = load(text, path, delimiter, has_header)
    cap = _cap(max_rows, 50)
    esc = lambda v: v.replace("|", "\\|").replace("\r", "").replace("\n", " ").strip()
    lines = ["| " + " | ".join(esc(n) for n in names) + " |", "| " + " | ".join("---" for _ in names) + " |"]
    lines += ["| " + " | ".join(esc(c) for c in r) + " |" for r in rows[:cap]]
    if len(rows) > cap:
        lines.append(f"\n_{len(rows) - cap} more rows not shown._")
    return "\n".join(lines)


if __name__ == "__main__":
    s.run()
