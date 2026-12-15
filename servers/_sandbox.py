"""Shared helper: confine file access to one root folder (env MCP_ROOT, default: current directory)."""
import os

MAX_FILE_BYTES = 2 * 1024 * 1024


def root():
    return os.path.realpath(os.path.expanduser(os.environ.get("MCP_ROOT") or os.getcwd()))


def safe_path(p):
    """Resolve p (relative to the root) and refuse anything that escapes it, including via symlinks."""
    r = root()
    full = os.path.realpath(os.path.join(r, os.path.expanduser(p)))
    if full != r and not full.startswith(r + os.sep):
        raise ValueError(f"path is outside the allowed folder ({r}); set MCP_ROOT to change it")
    return full


def read_text(p, max_bytes=MAX_FILE_BYTES):
    full = safe_path(p)
    if not os.path.isfile(full):
        raise ValueError(f"not a file: {p}")
    if os.path.getsize(full) > max_bytes:
        raise ValueError(f"file too large (limit {max_bytes} bytes)")
    with open(full, encoding="utf-8", errors="replace") as f:
        return f.read()


def walk(rel=".", max_files=5000, skip_dirs=(".git", "node_modules", "__pycache__", ".venv", "venv")):
    """Yield (relative_path, full_path) for files under rel, bounded and without following symlinked dirs."""
    base = safe_path(rel)
    n = 0
    for d, dirs, files in os.walk(base, followlinks=False):
        dirs[:] = sorted(x for x in dirs if x not in skip_dirs)
        for f in sorted(files):
            full = os.path.join(d, f)
            if os.path.islink(full):
                continue
            n += 1
            if n > max_files:
                return
            yield os.path.relpath(full, root()), full
