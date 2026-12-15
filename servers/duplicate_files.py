#!/usr/bin/env python3
"""MCP server: find duplicate files (same size, then same SHA-256) and report wasted space. READ-ONLY.

This server NEVER deletes, moves, renames or modifies anything; it only reports. Deciding which
copy to keep and removing the others is left to the human.
Limits: bounded by file count and total bytes hashed; files are streamed in chunks; symlinks are
skipped (never followed); identical content only (no near-duplicates); hard links to the same
inode are counted once so they are not reported as wasted space.
"""
import hashlib, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _sandbox

s = Server("duplicate-files", "0.1.0")
VENDOR = {".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv"}
MAX_FILES, MAX_HASH_BYTES, CHUNK = 50000, 2 * 1024 ** 3, 1024 * 1024


def sha256(full, budget):
    h, n = hashlib.sha256(), 0
    with open(full, "rb") as f:
        while True:
            b = f.read(CHUNK)
            if not b:
                break
            n += len(b)
            h.update(b)
    return h.hexdigest(), n


def find_dups(path=".", min_size=1024, max_sets=20, skip_vendor=True):
    for name, v in (("min_size", min_size), ("max_sets", max_sets)):
        if not isinstance(v, int) or isinstance(v, bool) or v < 0:
            raise ValueError(f"{name} must be a non-negative integer")
    max_sets = max(1, min(max_sets, 100))
    base = _sandbox.safe_path(path)
    if not os.path.isdir(base):
        raise ValueError(f"not a folder: {path}")
    root = _sandbox.root()
    by_size, seen, n_files, truncated = {}, set(), 0, False
    for d, dirs, names in os.walk(base, followlinks=False):
        dirs[:] = sorted(x for x in dirs if not (skip_vendor and x in VENDOR) and not os.path.islink(os.path.join(d, x)))
        for n in sorted(names):
            full = os.path.join(d, n)
            if os.path.islink(full):
                continue
            try:
                st = os.stat(full)
            except OSError:
                continue
            if not os.path.isfile(full) or st.st_size < max(min_size, 1):
                continue
            key = (st.st_dev, st.st_ino)
            if key in seen:
                continue  # hard link to a file we already have
            seen.add(key)
            n_files += 1
            if n_files > MAX_FILES:
                truncated = True
                break
            by_size.setdefault(st.st_size, []).append(full)
        if truncated:
            break
    hashed_bytes, hashed_files, budget_hit = 0, 0, False
    sets = []
    for size in sorted(by_size, reverse=True):
        group = by_size[size]
        if len(group) < 2:
            continue
        by_hash = {}
        for full in group:
            if hashed_bytes + size > MAX_HASH_BYTES:
                budget_hit = True
                break
            try:
                hx, n = sha256(full, None)
            except OSError:
                continue
            hashed_bytes += n
            hashed_files += 1
            by_hash.setdefault(hx, []).append(os.path.relpath(full, root))
        for hx, paths in by_hash.items():
            if len(paths) > 1:
                sets.append({"sha256": hx, "size": size, "copies": len(paths), "wasted_bytes": size * (len(paths) - 1),
                             "files": sorted(paths)[:20], "files_truncated": len(paths) > 20})
        if budget_hit:
            break
    sets.sort(key=lambda x: -x["wasted_bytes"])
    return {"duplicate_sets": len(sets), "total_wasted_bytes": sum(x["wasted_bytes"] for x in sets),
            "sets": sets[:max_sets], "sets_shown": min(len(sets), max_sets), "files_considered": n_files,
            "files_hashed": hashed_files, "bytes_hashed": hashed_bytes, "scan_truncated": truncated,
            "hash_budget_reached": budget_hit,
            "note": "Report only. Nothing was deleted or changed and this tool cannot delete. Review before removing any copy."}


@s.tool("find_duplicates", "Report sets of identical files (grouped by size, then streamed SHA-256) and the bytes wasted by extra copies. "
        "READ-ONLY: never deletes or changes anything. min_size (bytes, default 1024) skips small files; max_sets caps output (default 20, max 100).",
        {"path": {"type": "string", "description": "Folder relative to MCP_ROOT (default '.')"},
         "min_size": {"type": "integer"}, "max_sets": {"type": "integer"},
         "skip_vendor": {"type": "boolean", "description": "Skip .git, node_modules, venvs (default true)"}})
def find_duplicates(path=".", min_size=1024, max_sets=20, skip_vendor=True):
    return find_dups(path, min_size, max_sets, skip_vendor)


if __name__ == "__main__":
    s.run()
