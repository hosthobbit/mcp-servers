#!/usr/bin/env python3
"""MCP server: sha256 manifests and integrity checks for files inside the sandbox folder (read-only, streamed, bounded)."""
import hashlib, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _sandbox

# HONEST LIMITS: detects changes, not tampering by someone who can also rewrite the manifest (store it elsewhere to rely on it).
# Hashes content only: not permissions, owners, timestamps or empty directories. Symlinks are skipped. Skips .git, node_modules,
# __pycache__, .venv, venv. Bounded: at most MAX_FILES files, MAX_FILE_BYTES per file and MAX_TOTAL_BYTES per call; anything over is
# reported as skipped (never silently ignored). Nothing is written to disk. SHA-256 only (no MD5/SHA-1).
s = Server("file-integrity", "0.1.0")
MAX_FILES = 5000
MANIFEST_FILES = 300          # manifest entries are listed in the output; keeps JSON complete under the 50 kB output cap
MAX_FILE_BYTES = 512 * 1024 * 1024
MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024
CHUNK = 1024 * 1024
MANIFEST_CHARS = 45000


def sha256_file(full):
    h, size = hashlib.sha256(), 0
    with open(full, "rb") as f:
        while True:
            b = f.read(CHUNK)
            if not b:
                break
            size += len(b)
            h.update(b)
    return h.hexdigest(), size


def _entries(path, limit=MAX_FILES):
    """Return (base_dir, [(rel_posix, full)], truncated). path may be a file or directory."""
    full = _sandbox.safe_path(path)
    if os.path.isfile(full):
        return os.path.dirname(full), [(os.path.basename(full), full)], False
    if not os.path.isdir(full):
        raise ValueError(f"not a file or folder: {path}")
    items = []
    truncated = False
    for rel, f in _sandbox.walk(os.path.relpath(full, _sandbox.root()), max_files=MAX_FILES + 1):
        if len(items) >= limit:
            truncated = True
            break
        items.append((os.path.relpath(f, full).replace(os.sep, "/"), f))
    items.sort()
    return full, items, truncated


def hash_entries(items):
    """Hash (rel, full) pairs within byte limits. Returns (files{rel:(sha,size)}, skipped{rel:reason})."""
    files, skipped, total = {}, {}, 0
    for rel, full in items:
        try:
            size = os.path.getsize(full)
        except OSError as e:
            skipped[rel] = f"unreadable ({e.__class__.__name__})"
            continue
        if size > MAX_FILE_BYTES:
            skipped[rel] = f"larger than {MAX_FILE_BYTES} bytes"
        elif total + size > MAX_TOTAL_BYTES:
            skipped[rel] = "total byte limit reached"
        else:
            try:
                files[rel] = sha256_file(full)
                total += size
            except OSError as e:
                skipped[rel] = f"unreadable ({e.__class__.__name__})"
    return files, skipped


@s.tool("make_manifest",
        "Hash every file under a folder (or one file) with SHA-256 and return a manifest as JSON text. Does not write anything; save the text yourself "
        "somewhere safe. Lists at most 300 files per manifest (the 'truncated' flag says if more exist); skips symlinks and .git/node_modules.",
        {"path": {"type": "string", "description": "folder or file inside the sandbox root"}}, ["path"])
def make_manifest(path):
    base, items, trunc = _entries(path, MANIFEST_FILES)
    files, skipped = hash_entries(items)
    man = {"version": 1, "algorithm": "sha256", "truncated": trunc, "files": {k: {"sha256": v[0], "size": v[1]} for k, v in files.items()}, "skipped": skipped}
    txt = json.dumps(man, separators=(",", ":"))
    while len(txt) > MANIFEST_CHARS and man["files"]:
        for k in list(man["files"])[-max(1, len(man["files"]) // 10):]:
            del man["files"][k]
        man["truncated"] = True
        txt = json.dumps(man, separators=(",", ":"))
    return txt


def _load_manifest(manifest_json):
    try:
        m = json.loads(manifest_json) if isinstance(manifest_json, str) else manifest_json
    except ValueError as e:
        raise ValueError(f"manifest_json is not valid JSON: {e}")
    if not isinstance(m, dict) or not isinstance(m.get("files"), dict) or m.get("algorithm", "sha256") != "sha256":
        raise ValueError("manifest must be a sha256 manifest from make_manifest (object with a 'files' object)")
    for k, v in m["files"].items():
        if not isinstance(v, dict) or not isinstance(v.get("sha256"), str):
            raise ValueError(f"bad manifest entry for {k!r}")
    return m


@s.tool("verify_manifest",
        "Check a folder against a manifest from make_manifest. Reports added, removed and changed files (up to 50 each, plus counts). "
        "If the manifest was truncated, 'added' may be incomplete or wrong and this is flagged.",
        {"path": {"type": "string"}, "manifest_json": {"type": "string", "description": "the JSON text returned by make_manifest"}}, ["path", "manifest_json"])
def verify_manifest(path, manifest_json):
    man = _load_manifest(manifest_json)
    base, items, trunc = _entries(path)
    present = dict(items)
    expected = man["files"]
    removed = sorted(k for k in expected if k not in present)
    added = sorted(k for k in present if k not in expected)
    to_hash = [(k, present[k]) for k in sorted(expected) if k in present]
    files, skipped = hash_entries(to_hash)
    changed = sorted(k for k, (sha, _) in files.items() if sha != expected[k]["sha256"])
    ok = not (removed or added or changed or skipped)
    r = {"ok": ok and not trunc, "checked": len(files), "counts": {"added": len(added), "removed": len(removed), "changed": len(changed), "skipped": len(skipped)},
         "added": added[:50], "removed": removed[:50], "changed": changed[:50], "skipped": dict(list(skipped.items())[:50])}
    warn = []
    if man.get("truncated"):
        warn.append("The manifest was truncated when created, so files it never listed show as 'added'.")
    if trunc:
        warn.append(f"The folder has more than {MAX_FILES} files; the check is incomplete.")
    if man.get("skipped"):
        warn.append("Some files were skipped when the manifest was made and are not covered.")
    if warn:
        r["warnings"] = warn
    return r


@s.tool("compare_files",
        "Compare two files in the sandbox by size and SHA-256. If same size but different content, reports the first differing byte offset.",
        {"a": {"type": "string"}, "b": {"type": "string"}}, ["a", "b"])
def compare_files(a, b):
    fa, fb = _sandbox.safe_path(a), _sandbox.safe_path(b)
    for p, raw in ((fa, a), (fb, b)):
        if not os.path.isfile(p):
            raise ValueError(f"not a file: {raw}")
        if os.path.getsize(p) > MAX_FILE_BYTES:
            raise ValueError(f"file too large (limit {MAX_FILE_BYTES} bytes): {raw}")
    ha, sa = sha256_file(fa)
    hb, sb = sha256_file(fb)
    r = {"identical": ha == hb, "a": {"sha256": ha, "size": sa}, "b": {"sha256": hb, "size": sb}}
    if ha != hb and sa == sb:
        off = 0
        with open(fa, "rb") as x, open(fb, "rb") as y:
            while True:
                ca, cb = x.read(CHUNK), y.read(CHUNK)
                if ca != cb:
                    r["first_difference_offset"] = off + next(i for i, (p, q) in enumerate(zip(ca, cb)) if p != q)
                    break
                if not ca:
                    break
                off += len(ca)
    return r


@s.tool("hash_tree_summary",
        "Summarise a folder: file count, total bytes, top extensions and ONE combined SHA-256 over all file paths and contents (changes if any file is added, removed, renamed or edited).",
        {"path": {"type": "string"}}, ["path"])
def hash_tree_summary(path):
    base, items, trunc = _entries(path)
    files, skipped = hash_entries(items)
    top = hashlib.sha256()
    ext = {}
    for rel in sorted(files):
        top.update(f"{rel}\0{files[rel][0]}\n".encode("utf-8", "surrogateescape"))
        e = os.path.splitext(rel)[1].lower() or "(none)"
        ext[e] = ext.get(e, 0) + 1
    r = {"files": len(files), "total_bytes": sum(v[1] for v in files.values()), "tree_sha256": top.hexdigest(),
         "top_extensions": dict(sorted(ext.items(), key=lambda kv: -kv[1])[:10]), "skipped": dict(list(skipped.items())[:50]), "truncated": trunc}
    if trunc or skipped:
        r["warning"] = "Incomplete: the tree hash covers only the files listed as hashed."
    return r


if __name__ == "__main__":
    s.run()
