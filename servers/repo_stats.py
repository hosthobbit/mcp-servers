#!/usr/bin/env python3
"""MCP server: read-only code statistics for a folder (lines by language, largest files, comment ratio).

Limits: language is guessed from the file extension only; comment ratio is a line-based estimate
(block comments inside strings or odd syntax can be miscounted); binary files and vendor/build
folders are skipped; scans are capped by file count and file size; symlinks are never followed.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _sandbox

s = Server("repo-stats", "0.1.0")

# ext -> (language, line-comment prefixes, block comment (start, end) or None)
C = (("//",), ("/*", "*/"))
HASH = (("#",), None)
LANGS = {
    ".py": ("Python", ("#",), None), ".js": ("JavaScript", *C), ".jsx": ("JavaScript", *C), ".mjs": ("JavaScript", *C),
    ".cjs": ("JavaScript", *C), ".ts": ("TypeScript", *C), ".tsx": ("TypeScript", *C), ".java": ("Java", *C),
    ".kt": ("Kotlin", *C), ".kts": ("Kotlin", *C), ".swift": ("Swift", *C), ".m": ("Objective-C", *C),
    ".mm": ("Objective-C++", *C), ".c": ("C", *C), ".h": ("C/C++ Header", *C), ".cpp": ("C++", *C), ".cc": ("C++", *C),
    ".hpp": ("C++", *C), ".cs": ("C#", *C), ".go": ("Go", *C), ".rs": ("Rust", *C), ".php": ("PHP", ("//", "#"), ("/*", "*/")),
    ".rb": ("Ruby", ("#",), None), ".pl": ("Perl", ("#",), None), ".lua": ("Lua", ("--",), ("--[[", "]]")),
    ".sh": ("Shell", ("#",), None), ".bash": ("Shell", ("#",), None), ".zsh": ("Shell", ("#",), None),
    ".ps1": ("PowerShell", ("#",), ("<#", "#>")), ".bat": ("Batch", ("REM ", "::"), None),
    ".sql": ("SQL", ("--",), ("/*", "*/")), ".html": ("HTML", (), ("<!--", "-->")), ".htm": ("HTML", (), ("<!--", "-->")),
    ".css": ("CSS", (), ("/*", "*/")), ".scss": ("SCSS", ("//",), ("/*", "*/")), ".sass": ("Sass", ("//",), None),
    ".less": ("Less", ("//",), ("/*", "*/")), ".vue": ("Vue", ("//",), ("<!--", "-->")), ".svelte": ("Svelte", ("//",), ("<!--", "-->")),
    ".xml": ("XML", (), ("<!--", "-->")), ".json": ("JSON", (), None), ".yaml": ("YAML", ("#",), None), ".yml": ("YAML", ("#",), None),
    ".toml": ("TOML", ("#",), None), ".ini": ("INI", (";", "#"), None), ".md": ("Markdown", (), None), ".rst": ("reStructuredText", (), None),
    ".txt": ("Text", (), None), ".dart": ("Dart", *C), ".scala": ("Scala", *C), ".groovy": ("Groovy", *C), ".gradle": ("Gradle", *C),
    ".r": ("R", ("#",), None), ".jl": ("Julia", ("#",), ("#=", "=#")), ".ex": ("Elixir", ("#",), None), ".exs": ("Elixir", ("#",), None),
    ".erl": ("Erlang", ("%",), None), ".hs": ("Haskell", ("--",), ("{-", "-}")), ".clj": ("Clojure", (";",), None),
    ".ml": ("OCaml", (), ("(*", "*)")), ".fs": ("F#", ("//",), ("(*", "*)")), ".zig": ("Zig", ("//",), None),
    ".nim": ("Nim", ("#",), ("#[", "]#")), ".vb": ("Visual Basic", ("'",), None), ".asm": ("Assembly", (";",), None),
    ".s": ("Assembly", (";", "#"), ("/*", "*/")), ".tf": ("Terraform", ("#", "//"), ("/*", "*/")), ".proto": ("Protocol Buffers", ("//",), ("/*", "*/")),
    ".graphql": ("GraphQL", ("#",), None), ".cmake": ("CMake", ("#",), None), ".mk": ("Makefile", ("#",), None),
    ".dockerfile": ("Dockerfile", ("#",), None), ".tex": ("LaTeX", ("%",), None), ".vim": ("Vim script", ('"',), None),
    ".sol": ("Solidity", *C), ".v": ("Verilog", *C), ".cr": ("Crystal", ("#",), None), ".coffee": ("CoffeeScript", ("#",), ("###", "###")),
}
NAMES = {"makefile": ("Makefile", ("#",), None), "dockerfile": ("Dockerfile", ("#",), None), "cmakelists.txt": ("CMake", ("#",), None)}
VENDOR = {".git", ".hg", ".svn", "node_modules", "vendor", "__pycache__", ".venv", "venv", "env", "dist", "build", "target",
          ".gradle", ".idea", ".next", ".nuxt", "Pods", "DerivedData", ".tox", ".mypy_cache", ".pytest_cache", "bower_components", ".cache"}
MAX_FILES, MAX_FILE_BYTES = 20000, 5 * 1024 * 1024


def spec_for(name):
    low = name.lower()
    if low in NAMES:
        return NAMES[low]
    return LANGS.get(os.path.splitext(low)[1])


def is_binary(full):
    try:
        with open(full, "rb") as f:
            return b"\0" in f.read(4096)
    except OSError:
        return True


def count_file(full, line_c, block):
    code = comment = blank = 0
    in_block = False
    with open(full, encoding="utf-8", errors="replace") as f:
        for raw in f:
            ln = raw.strip()
            if not ln:
                blank += 1
            elif in_block:
                comment += 1
                if block and block[1] in ln:
                    in_block = False
            elif line_c and ln.startswith(line_c):
                comment += 1
            elif block and ln.startswith(block[0]):
                comment += 1
                if block[1] not in ln[len(block[0]):]:
                    in_block = True
            else:
                code += 1
    return code, comment, blank


def scan(path, max_files=MAX_FILES):
    base = _sandbox.safe_path(path)
    if not os.path.isdir(base):
        raise ValueError(f"not a folder: {path}")
    files, skipped = [], {"binary": 0, "too_large": 0, "unknown_ext": 0, "vendor_dirs": 0, "symlinks": 0}
    truncated = False
    for d, dirs, names in os.walk(base, followlinks=False):
        keep = []
        for x in sorted(dirs):
            if x in VENDOR:
                skipped["vendor_dirs"] += 1
            elif os.path.islink(os.path.join(d, x)):
                skipped["symlinks"] += 1
            else:
                keep.append(x)
        dirs[:] = keep
        for n in sorted(names):
            full = os.path.join(d, n)
            if os.path.islink(full):
                skipped["symlinks"] += 1
                continue
            sp = spec_for(n)
            if not sp:
                skipped["unknown_ext"] += 1
                continue
            try:
                size = os.path.getsize(full)
            except OSError:
                continue
            if size > MAX_FILE_BYTES:
                skipped["too_large"] += 1
                continue
            if is_binary(full):
                skipped["binary"] += 1
                continue
            if len(files) >= max_files:
                truncated = True
                break
            code, com, blank = count_file(full, sp[1], sp[2])
            files.append({"path": os.path.relpath(full, _sandbox.root()), "language": sp[0], "ext": os.path.splitext(n)[1].lower() or n,
                          "bytes": size, "code": code, "comment": com, "blank": blank, "lines": code + com + blank})
        if truncated:
            break
    return files, skipped, truncated


def _lim(n, default, hi):
    if n is None:
        return default
    if not isinstance(n, int) or isinstance(n, bool) or n < 1:
        raise ValueError("limit must be a positive integer")
    return min(n, hi)


def _group(files, key):
    g = {}
    for f in files:
        e = g.setdefault(f[key], {"files": 0, "code": 0, "comment": 0, "blank": 0, "lines": 0})
        e["files"] += 1
        for k in ("code", "comment", "blank", "lines"):
            e[k] += f[k]
    for e in g.values():
        d = e["code"] + e["comment"]
        e["comment_ratio"] = round(e["comment"] / d, 3) if d else 0.0
    return g


PROPS = {"path": {"type": "string", "description": "Folder relative to MCP_ROOT (default '.')"}}


@s.tool("summary", "Lines of code by language (code/comment/blank), file counts and an estimated comment ratio for a folder. "
        "Skips binary files, vendor/build folders and symlinks. Language comes from file extension only.", PROPS)
def summary(path="."):
    files, skipped, trunc = scan(path)
    by = _group(files, "language")
    langs = [{"language": k, **v} for k, v in sorted(by.items(), key=lambda kv: -kv[1]["code"])][:50]
    tot = {k: sum(f[k] for f in files) for k in ("code", "comment", "blank", "lines")}
    d = tot["code"] + tot["comment"]
    return {"files_counted": len(files), "totals": {**tot, "comment_ratio": round(tot["comment"] / d, 3) if d else 0.0},
            "languages": langs, "skipped": skipped, "truncated": trunc,
            "note": "Comment ratio = comment lines / (code + comment lines), a line-based estimate."}


@s.tool("largest_files", "The largest source files by line count (and bytes) in a folder.",
        {**PROPS, "limit": {"type": "integer", "description": "How many (default 10, max 100)"}})
def largest_files(path=".", limit=10):
    n = _lim(limit, 10, 100)
    files, skipped, trunc = scan(path)
    top = sorted(files, key=lambda f: -f["lines"])[:n]
    return {"files": [{k: f[k] for k in ("path", "language", "lines", "code", "bytes")} for f in top], "truncated": trunc}


@s.tool("by_extension", "File counts and line totals grouped by file extension.", PROPS)
def by_extension(path="."):
    files, skipped, trunc = scan(path)
    by = _group(files, "ext")
    rows = [{"ext": k, **v} for k, v in sorted(by.items(), key=lambda kv: -kv[1]["lines"])][:60]
    return {"extensions": rows, "truncated": trunc}


if __name__ == "__main__":
    s.run()
