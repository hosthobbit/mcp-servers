#!/usr/bin/env python3
"""MCP server: read-only audit of a LOCAL WordPress folder (versions, wp-config risks, suspicious PHP, permissions)."""
import os, re, stat, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _sandbox

# Scans a WordPress folder on this machine (inside MCP_ROOT). Strictly read-only: it never writes, deletes, runs PHP
# or follows symlinks. Everything here is a HEURISTIC: findings are leads to look at, not proof of compromise, and a
# clean result is not proof of safety (obfuscated, multi-line or encoded malware will be missed; only line-by-line
# text patterns are checked). wp-config.php is only read from the folder you give (WordPress also allows it one
# level up). Secrets are never returned: DB credentials and salt values are not output, only key names and verdicts.
s = Server("wp-local-audit", "0.1.0")
CAP = 50
MAX_SCAN_FILES = 20000
MAX_PHP_BYTES = 1024 * 1024
SKIP = {".git", "node_modules", "__pycache__"}
PHP_EXT = (".php", ".phtml", ".php3", ".php4", ".php5", ".php7", ".phar", ".inc")
SALT_KEYS = ("AUTH_KEY", "SECURE_AUTH_KEY", "LOGGED_IN_KEY", "NONCE_KEY",
             "AUTH_SALT", "SECURE_AUTH_SALT", "LOGGED_IN_SALT", "NONCE_SALT")
PLACEHOLDERS = ("put your unique phrase here", "your unique phrase", "changeme", "change me", "secret")
PATTERNS = [  # (name, regex) -- line-by-line text heuristics only
    ("eval_base64_decode", re.compile(r"eval\s*\(\s*base64_decode", re.I)),
    ("eval_gzinflate_or_rot13", re.compile(r"eval\s*\(\s*(gzinflate|gzuncompress|str_rot13)\s*\(", re.I)),
    ("gzinflate_base64_decode", re.compile(r"gzinflate\s*\(\s*base64_decode", re.I)),
    ("preg_replace_e_modifier", re.compile(r"preg_replace\s*\(\s*(['\"])([/#~|!@%])[^'\"\n]*\2[a-zA-Z]*e[a-zA-Z]*\1", re.I)),
    ("eval_of_request_input", re.compile(r"eval\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)", re.I)),
    ("assert_of_request_input", re.compile(r"assert\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)", re.I)),
]
NOTE = ("Heuristic scan: findings are leads, not proof of compromise, and a clean result is not proof of safety. "
        "Read-only; symlinks are not followed.")


def _base(folder):
    base = _sandbox.safe_path(folder or ".")
    if not os.path.isdir(base):
        raise ValueError(f"not a folder: {folder}")
    return base


def _wp_base(folder):
    base = _base(folder)
    if not (os.path.isfile(os.path.join(base, "wp-includes", "version.php")) or os.path.isdir(os.path.join(base, "wp-content"))):
        raise ValueError("this folder does not look like a WordPress root (no wp-includes/version.php or wp-content)")
    return base


def _head(path, n=8192):
    """Read the start of a regular, non-symlink file; '' otherwise."""
    try:
        if os.path.islink(path) or not os.path.isfile(path):
            return ""
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read(n)
    except OSError:
        return ""


def _hdr(text, name):
    m = re.search(r"^[ \t/*#@]*" + re.escape(name) + r":[ \t]*(.+?)[ \t*/]*$", text, re.M | re.I)
    return m.group(1).strip()[:120] if m else None


def _subdirs(path):
    try:
        names = sorted(os.listdir(path))
    except OSError:
        return []
    return [n for n in names if not n.startswith(".") and os.path.isdir(os.path.join(path, n)) and not os.path.islink(os.path.join(path, n))]


def inventory_of(base):
    ver = re.search(r"\$wp_version\s*=\s*['\"]([^'\"]{1,30})['\"]", _head(os.path.join(base, "wp-includes", "version.php")))
    pdir = os.path.join(base, "wp-content", "plugins")
    plugins = []
    for slug in _subdirs(pdir):
        d = os.path.join(pdir, slug)
        rec = {"slug": slug, "name": None, "version": None, "requires_wp": None, "requires_php": None}
        for fn in sorted(os.listdir(d)):
            if fn.endswith(".php"):
                h = _head(os.path.join(d, fn))
                if _hdr(h, "Plugin Name"):
                    rec.update(name=_hdr(h, "Plugin Name"), version=_hdr(h, "Version"), requires_wp=_hdr(h, "Requires at least"),
                               requires_php=_hdr(h, "Requires PHP"), file=fn)
                    break
        plugins.append(rec)
    try:
        for fn in sorted(os.listdir(pdir)):  # single-file plugins
            if fn.endswith(".php") and fn != "index.php":
                h = _head(os.path.join(pdir, fn))
                if _hdr(h, "Plugin Name"):
                    plugins.append({"slug": fn[:-4], "name": _hdr(h, "Plugin Name"), "version": _hdr(h, "Version"),
                                    "requires_wp": _hdr(h, "Requires at least"), "requires_php": _hdr(h, "Requires PHP"), "file": fn})
    except OSError:
        pass
    tdir = os.path.join(base, "wp-content", "themes")
    themes = []
    for slug in _subdirs(tdir):
        h = _head(os.path.join(tdir, slug, "style.css"))
        themes.append({"slug": slug, "name": _hdr(h, "Theme Name"), "version": _hdr(h, "Version"),
                       "requires_wp": _hdr(h, "Requires at least"), "requires_php": _hdr(h, "Requires PHP")})
    return {"core_version": ver.group(1) if ver else None,
            "plugin_count": len(plugins), "plugins": plugins[:CAP],
            "theme_count": len(themes), "themes": themes[:CAP],
            "truncated": len(plugins) > CAP or len(themes) > CAP,
            "notes": [NOTE, "Versions come from file headers on disk; compare them with wp_org_info or the vendor changelog. mu-plugins are not listed."]}


def config_findings(text):
    lines = [l for l in text.splitlines() if not l.lstrip().startswith(("//", "#", "/*", "*"))]
    code = "\n".join(lines)
    out = []

    def add(i, sev, msg):
        out.append({"id": i, "severity": sev, "message": msg})

    m = re.search(r"define\s*\(\s*['\"]WP_DEBUG['\"]\s*,\s*(true|false|[^)]*)\)", code, re.I)
    if m and m.group(1).strip().lower() == "true":
        add("wp_debug_on", "medium", "WP_DEBUG is true; turn it off on live sites (it can print paths and errors to visitors).")
    m = re.search(r"define\s*\(\s*['\"]WP_DEBUG_LOG['\"]\s*,\s*(true|['\"][^'\"]+['\"])", code, re.I)
    if m:
        add("wp_debug_log_on", "low", "WP_DEBUG_LOG is enabled; make sure wp-content/debug.log is not publicly readable.")
    m = re.search(r"define\s*\(\s*['\"]WP_DEBUG_DISPLAY['\"]\s*,\s*true", code, re.I)
    if m:
        add("wp_debug_display_on", "medium", "WP_DEBUG_DISPLAY is true; errors may be shown to visitors.")
    salts = {}
    for k in SALT_KEYS:
        mm = re.search(r"define\s*\(\s*['\"]" + k + r"['\"]\s*,\s*(['\"])(.*?)\1\s*\)", code)
        salts[k] = mm.group(2) if mm else None
    missing = [k for k, v in salts.items() if v is None]
    weak = [k for k, v in salts.items() if v is not None and (len(v) < 20 or any(p in v.lower() for p in PLACEHOLDERS) or v.strip().lower() == k.lower())]
    vals = [v for v in salts.values() if v]
    dup = len(vals) != len(set(vals))
    if missing:
        add("salts_missing", "medium", f"Authentication keys/salts not found in wp-config.php: {', '.join(missing)} (values never shown).")
    if weak:
        add("salts_default_or_weak", "high", f"Salts look like placeholders or are very short: {', '.join(weak)} (values never shown). Generate new ones.")
    if dup and not weak:
        add("salts_duplicated", "medium", "Some salt values are identical to each other (values never shown).")
    m = re.search(r"\$table_prefix\s*=\s*['\"]([^'\"]*)['\"]", code)
    if m and m.group(1) == "wp_":
        add("default_table_prefix", "info", "Table prefix is the default 'wp_'. Minor hardening note only; changing it on a live site is risky.")
    m = re.search(r"define\s*\(\s*['\"]DISALLOW_FILE_EDIT['\"]\s*,\s*true", code, re.I)
    if not m:
        add("file_edit_allowed", "low", "DISALLOW_FILE_EDIT is not set to true; admins can edit plugin/theme code from the dashboard.")
    return out


def _walk(base):
    """Yield (relpath, fullpath, is_dir) without following symlinks, bounded. Sets truncated via list holder."""
    n = 0
    for d, dirs, files in os.walk(base, followlinks=False):
        dirs[:] = sorted(x for x in dirs if x not in SKIP and not os.path.islink(os.path.join(d, x)))
        if d != base:
            yield os.path.relpath(d, base), d, True
        for f in sorted(files):
            full = os.path.join(d, f)
            if os.path.islink(full):
                continue
            n += 1
            if n > MAX_SCAN_FILES:
                yield None, None, None
                return
            yield os.path.relpath(full, base), full, False


def suspicious_in(base):
    found, truncated, scanned = [], False, 0
    for rel, full, isdir in _walk(base):
        if rel is None:
            truncated = True
            break
        if isdir or not rel.lower().endswith(PHP_EXT):
            continue
        scanned += 1
        parts = rel.replace(os.sep, "/").split("/")
        in_uploads = len(parts) > 2 and parts[0] == "wp-content" and parts[1] == "uploads"
        try:
            size = os.path.getsize(full)
        except OSError:
            continue
        text = _head(full, MAX_PHP_BYTES) if size <= MAX_PHP_BYTES else ""
        if in_uploads and not (parts[-1] == "index.php" and size < 100 and "silence is golden" in text.lower()):
            found.append({"path": "/".join(parts), "line": None, "pattern": "php_file_in_uploads"})
        per_file = 0
        for i, line in enumerate(text.splitlines(), 1):
            for name, rx in PATTERNS:
                if rx.search(line[:20000]):
                    found.append({"path": "/".join(parts), "line": i, "pattern": name})
                    per_file += 1
            if per_file >= 5:
                break
    return {"scanned_php_files": scanned, "finding_count": len(found), "findings": found[:CAP],
            "truncated": truncated or len(found) > CAP}


def perms_in(base):
    ww_files, ww_dirs, truncated = [], [], False
    for rel, full, isdir in _walk(base):
        if rel is None:
            truncated = True
            break
        try:
            mode = os.lstat(full).st_mode
        except OSError:
            continue
        if mode & stat.S_IWOTH:
            (ww_dirs if isdir else ww_files).append({"path": rel.replace(os.sep, "/"), "mode": oct(stat.S_IMODE(mode))})
    cfg = os.path.join(base, "wp-config.php")
    conf = None
    if os.path.isfile(cfg) and not os.path.islink(cfg):
        mode = stat.S_IMODE(os.lstat(cfg).st_mode)
        sev = "high" if mode & stat.S_IWOTH else "medium" if mode & stat.S_IWGRP else "info" if mode & stat.S_IROTH else "ok"
        conf = {"mode": oct(mode), "severity": sev,
                "advice": "600 or 640 is typical; world-writable is a problem, world-readable is a note (some hosts need 644)."}
    return {"world_writable_file_count": len(ww_files), "world_writable_dir_count": len(ww_dirs),
            "world_writable_files": ww_files[:CAP], "world_writable_dirs": ww_dirs[:CAP], "wp_config": conf,
            "truncated": truncated or len(ww_files) > CAP or len(ww_dirs) > CAP,
            "notes": [NOTE, "Unix mode bits only; they say nothing about which user runs PHP or ACLs."]}


FOLDER = {"folder": {"type": "string", "description": "WordPress root, relative to MCP_ROOT (default '.')"}}


@s.tool("inventory", "List WordPress core version (wp-includes/version.php) plus plugins and themes with Name/Version/Requires headers read from disk. Read-only, capped at 50 each. Heuristic: reads headers only.", FOLDER)
def inventory(folder="."):
    return inventory_of(_wp_base(folder))


@s.tool("config_risks", "Check wp-config.php for WP_DEBUG on, default/placeholder/short/duplicate salts, default 'wp_' table prefix and missing DISALLOW_FILE_EDIT. NEVER returns DB credentials or salt values. Heuristic text checks only; commented-out blocks may be misread.", FOLDER)
def config_risks(folder="."):
    base = _wp_base(folder)
    cfg = os.path.join(base, "wp-config.php")
    if os.path.islink(cfg) or not os.path.isfile(cfg):
        raise ValueError("wp-config.php not found in this folder (it may be one level up, or a symlink, which is not followed)")
    f = config_findings(_head(cfg, _sandbox.MAX_FILE_BYTES))
    return {"finding_count": len(f), "findings": f, "notes": [NOTE, "Secrets are redacted: only key names and verdicts are shown."]}


@s.tool("suspicious_php", "Flag .php files inside wp-content/uploads and lines matching known-bad patterns (eval(base64_decode, eval(gzinflate, gzinflate(base64, preg_replace /e, eval/assert of request input). Returns path, line number and pattern name only, never line content. Capped at 50. Heuristic: leads, not proof of compromise; obfuscated code is missed.", FOLDER)
def suspicious_php(folder="."):
    r = suspicious_in(_wp_base(folder))
    r["notes"] = [NOTE, "Legitimate code can match (for example security plugins); review each lead by hand."]
    return r


@s.tool("permissions", "List world-writable files and directories and report the wp-config.php mode. Read-only, capped at 50 each. Heuristic: Unix mode bits only.", FOLDER)
def permissions(folder="."):
    return perms_in(_wp_base(folder))


if __name__ == "__main__":
    s.run()
