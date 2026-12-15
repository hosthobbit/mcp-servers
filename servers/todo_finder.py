#!/usr/bin/env python3
"""MCP server: find TODO/FIXME/HACK/XXX/NOTE comments in a folder, with file:line, grouped and counted (read-only).

Limits: text match on the tag word (case-sensitive, upper-case only) near a comment marker or at
the start of a line; it does not parse code, so a tag inside a string literal can be reported.
Binary files, vendor folders and files over 1 MB are skipped; symlinks are never followed.
"""
import fnmatch, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _sandbox

s = Server("todo-finder", "0.1.0")
TAGS = ("TODO", "FIXME", "HACK", "XXX", "NOTE")
VENDOR = {".git", ".hg", ".svn", "node_modules", "vendor", "__pycache__", ".venv", "venv", "dist", "build", "target", ".next", "Pods", ".tox"}
MAX_FILES, MAX_FILE_BYTES, MAX_LINE = 10000, 1024 * 1024, 200
MARK = r"(?:#|//|/\*|\*|--|;|%|<!--|'|\"\"\"|rem\b)"


def pattern(tags):
    alt = "|".join(re.escape(t) for t in tags)
    return re.compile(rf"(?:{MARK}\s*|^\s*)\b({alt})\b(?:\([^)]*\))?[\s:\-]*(.*)", re.M)


def find(path=".", tags=None, glob=None, limit=100):
    tags = [t.upper() for t in (tags or TAGS)]
    bad = [t for t in tags if t not in TAGS]
    if bad:
        raise ValueError(f"unknown tag(s) {bad}; choose from {list(TAGS)}")
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
        raise ValueError("limit must be a positive integer")
    limit = min(limit, 500)
    base = _sandbox.safe_path(path)
    if not os.path.isdir(base):
        raise ValueError(f"not a folder: {path}")
    rx = pattern(tags)
    root = _sandbox.root()
    counts = {t: 0 for t in tags}
    by_file, items = {}, []
    scanned = 0
    truncated = False
    for d, dirs, names in os.walk(base, followlinks=False):
        dirs[:] = sorted(x for x in dirs if x not in VENDOR and not os.path.islink(os.path.join(d, x)))
        for n in sorted(names):
            full = os.path.join(d, n)
            rel = os.path.relpath(full, root)
            if os.path.islink(full):
                continue
            if glob and not (fnmatch.fnmatch(rel, glob) or fnmatch.fnmatch(n, glob)):
                continue
            try:
                if os.path.getsize(full) > MAX_FILE_BYTES:
                    continue
                with open(full, "rb") as f:
                    if b"\0" in f.read(2048):
                        continue
                with open(full, encoding="utf-8", errors="replace") as fh:
                    text = fh.read()
            except OSError:
                continue
            scanned += 1
            if scanned > MAX_FILES:
                truncated = True
                break
            for i, line in enumerate(text.splitlines(), 1):
                if len(line) > 2000:
                    continue
                m = rx.search(line)
                if m:
                    counts[m.group(1)] += 1
                    by_file[rel] = by_file.get(rel, 0) + 1
                    if len(items) < limit:
                        items.append({"tag": m.group(1), "file": rel, "line": i, "text": m.group(2).strip()[:MAX_LINE]})
        if truncated:
            break
    total = sum(counts.values())
    top = sorted(by_file.items(), key=lambda kv: -kv[1])[:10]
    return {"total": total, "counts": counts, "returned": len(items), "results_capped": total > len(items),
            "files_scanned": scanned, "scan_truncated": truncated,
            "top_files": [{"file": f, "count": c} for f, c in top], "items": items}


@s.tool("find_todos", "Find TODO/FIXME/HACK/XXX/NOTE comments with file:line and text; counts per tag and per file. "
        "Optional tag filter and path glob (e.g. 'src/*.py' or '*.js'). Result list capped (default 100, max 500).",
        {"path": {"type": "string", "description": "Folder relative to MCP_ROOT (default '.')"},
         "tags": {"type": "array", "items": {"type": "string"}, "description": "Subset of TODO, FIXME, HACK, XXX, NOTE"},
         "glob": {"type": "string", "description": "fnmatch pattern on relative path or file name"},
         "limit": {"type": "integer"}})
def find_todos(path=".", tags=None, glob=None, limit=100):
    if tags is not None and not isinstance(tags, list):
        raise ValueError("tags must be a list of strings")
    return find(path, tags, glob, limit)


if __name__ == "__main__":
    s.run()
