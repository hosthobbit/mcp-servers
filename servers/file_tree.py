#!/usr/bin/env python3
"""MCP server: read-only folder tree, file search, recent changes and disk usage by folder.

Limits: everything is bounded (depth, entries, files visited); symlinks are listed as links but
never followed; sizes are apparent file sizes (not disk blocks); common junk folders are ignored
by default (override with the ignore argument); it never writes, moves or deletes anything.
"""
import fnmatch, os, sys, time
from datetime import datetime, timezone
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _sandbox

s = Server("file-tree", "0.1.0")
DEFAULT_IGNORE = [".git", "node_modules", "__pycache__", ".venv", "venv", ".DS_Store", ".mypy_cache", ".pytest_cache"]
MAX_VISIT = 50000


def _int(name, v, default, lo, hi):
    if v is None:
        return default
    if not isinstance(v, int) or isinstance(v, bool) or v < lo:
        raise ValueError(f"{name} must be an integer >= {lo}")
    return min(v, hi)


def _ignore(ignore):
    if ignore is None:
        return DEFAULT_IGNORE
    if not isinstance(ignore, list) or not all(isinstance(x, str) for x in ignore):
        raise ValueError("ignore must be a list of glob strings")
    return ignore


def _ign(name, rel, pats):
    return any(fnmatch.fnmatch(name, p) or fnmatch.fnmatch(rel, p) for p in pats)


def _folder(path):
    base = _sandbox.safe_path(path)
    if not os.path.isdir(base):
        raise ValueError(f"not a folder: {path}")
    return base


def human(n):
    if n < 1024:
        return f"{n} B"
    v = float(n)
    for u in ("KB", "MB", "GB", "TB"):
        v /= 1024
        if v < 1024 or u == "TB":
            return f"{v:.1f} {u}"


def walk_files(base, pats, visit_cap=MAX_VISIT):
    """Yield (rel_to_root, full, lstat) for files (symlinks skipped). Sets .truncated on the generator via list."""
    root = _sandbox.root()
    n = 0
    for d, dirs, names in os.walk(base, followlinks=False):
        dirs[:] = sorted(x for x in dirs if not _ign(x, os.path.relpath(os.path.join(d, x), root), pats)
                         and not os.path.islink(os.path.join(d, x)))
        for f in sorted(names):
            full = os.path.join(d, f)
            rel = os.path.relpath(full, root)
            if _ign(f, rel, pats) or os.path.islink(full):
                continue
            n += 1
            if n > visit_cap:
                yield None
                return
            try:
                yield rel, full, os.lstat(full)
            except OSError:
                continue


@s.tool("tree", "Indented folder tree with file sizes. depth (default 3, max 10) and max_entries (default 200, max 1000) bound the output. "
        "Symlinks are shown but not followed.",
        {"path": {"type": "string"}, "depth": {"type": "integer"}, "max_entries": {"type": "integer"},
         "ignore": {"type": "array", "items": {"type": "string"}, "description": "Glob patterns to hide (default .git, node_modules, __pycache__, venvs)"}})
def tree(path=".", depth=3, max_entries=200, ignore=None):
    depth, cap, pats = _int("depth", depth, 3, 0, 10), _int("max_entries", max_entries, 200, 1, 1000), _ignore(ignore)
    base = _folder(path)
    root = _sandbox.root()
    lines, state = [os.path.relpath(base, root) if base != root else "."], {"n": 0, "cut": False}

    def rec(d, level):
        try:
            entries = sorted(os.scandir(d), key=lambda e: (not e.is_dir(follow_symlinks=False), e.name.lower()))
        except OSError:
            return
        for e in entries:
            if state["cut"]:
                return
            rel = os.path.relpath(e.path, root)
            if _ign(e.name, rel, pats):
                continue
            if state["n"] >= cap:
                state["cut"] = True
                return
            state["n"] += 1
            pad = "  " * level
            if e.is_symlink():
                lines.append(f"{pad}{e.name} -> (symlink, not followed)")
            elif e.is_dir(follow_symlinks=False):
                lines.append(f"{pad}{e.name}/")
                if level < depth:
                    rec(e.path, level + 1)
                else:
                    lines[-1] += "  [depth limit]"
            else:
                try:
                    lines.append(f"{pad}{e.name}  ({human(e.stat(follow_symlinks=False).st_size)})")
                except OSError:
                    lines.append(f"{pad}{e.name}")
    rec(base, 1)
    if state["cut"]:
        lines.append(f"... output cut at {cap} entries")
    return "\n".join(lines)


@s.tool("find", "Find files by name glob (e.g. '*.py', 'report-*.csv'); matches file name or relative path. Capped (default 100, max 500).",
        {"pattern": {"type": "string"}, "path": {"type": "string"}, "limit": {"type": "integer"},
         "ignore": {"type": "array", "items": {"type": "string"}}}, ["pattern"])
def find(pattern, path=".", limit=100, ignore=None):
    if not isinstance(pattern, str) or not pattern.strip():
        raise ValueError("pattern must be a non-empty string")
    limit, pats = _int("limit", limit, 100, 1, 500), _ignore(ignore)
    out, total, trunc = [], 0, False
    for item in walk_files(_folder(path), pats):
        if item is None:
            trunc = True
            break
        rel, full, st = item
        if fnmatch.fnmatch(os.path.basename(rel), pattern) or fnmatch.fnmatch(rel, pattern):
            total += 1
            if len(out) < limit:
                out.append({"path": rel, "bytes": st.st_size})
    return {"matches": total, "results": out, "results_capped": total > len(out), "scan_truncated": trunc}


@s.tool("recently_changed", "Most recently modified files. n (default 20, max 200) newest; optional since as ISO date/time (e.g. 2026-12-01 or 2026-12-01T09:00) or a relative age like '2d', '12h', '30m'.",
        {"path": {"type": "string"}, "n": {"type": "integer"}, "since": {"type": "string"}, "ignore": {"type": "array", "items": {"type": "string"}}})
def recently_changed(path=".", n=20, since=None, ignore=None):
    n, pats = _int("n", n, 20, 1, 200), _ignore(ignore)
    cutoff = None
    if since:
        if not isinstance(since, str):
            raise ValueError("since must be a string")
        units = {"m": 60, "h": 3600, "d": 86400, "w": 604800}
        if since[-1:] in units and since[:-1].isdigit():
            cutoff = time.time() - int(since[:-1]) * units[since[-1]]
        else:
            try:
                dt = datetime.fromisoformat(since)
            except ValueError:
                raise ValueError("since must be ISO date/time or like '2d', '12h', '30m'")
            cutoff = (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).timestamp()
    rows, trunc = [], False
    for item in walk_files(_folder(path), pats):
        if item is None:
            trunc = True
            break
        rel, full, st = item
        if cutoff is None or st.st_mtime >= cutoff:
            rows.append((st.st_mtime, rel, st.st_size))
    rows.sort(reverse=True)
    return {"matched": len(rows), "files": [{"path": r, "modified": datetime.fromtimestamp(m, timezone.utc).isoformat(timespec="seconds"), "bytes": b}
                                            for m, r, b in rows[:n]], "scan_truncated": trunc}


@s.tool("disk_usage_by_dir", "Total file bytes per immediate sub-folder (recursive), largest first, like a bounded 'du'. limit default 30, max 200.",
        {"path": {"type": "string"}, "limit": {"type": "integer"}, "ignore": {"type": "array", "items": {"type": "string"}}})
def disk_usage_by_dir(path=".", limit=30, ignore=None):
    limit, pats = _int("limit", limit, 30, 1, 200), _ignore(ignore)
    base = _folder(path)
    totals, trunc, grand = {}, False, 0
    for item in walk_files(base, pats):
        if item is None:
            trunc = True
            break
        rel, full, st = item
        sub = os.path.relpath(full, base).split(os.sep)
        key = sub[0] + "/" if len(sub) > 1 else "(files directly in folder)"
        e = totals.setdefault(key, [0, 0])
        e[0] += st.st_size
        e[1] += 1
        grand += st.st_size
    rows = sorted(totals.items(), key=lambda kv: -kv[1][0])
    return {"total_bytes": grand, "total_human": human(grand),
            "folders": [{"name": k, "bytes": v[0], "human": human(v[0]), "files": v[1]} for k, v in rows[:limit]],
            "scan_truncated": trunc}


if __name__ == "__main__":
    s.run()
