#!/usr/bin/env python3
"""MCP server: scan files or text for committed secrets (private keys, cloud/API tokens, JWTs) and report redacted locations only."""
# Output NEVER contains a secret value: each finding has file, line, rule, the key NAME where known, a preview of the
# first 4 characters plus the length, and a stable id. Limits: regex + entropy heuristics, so expect false positives
# (placeholders that look random) and misses (custom token formats, secrets split across lines, encoded/encrypted
# blobs, anything in skipped binary/large/vendor files). It scans the working tree only, not git history. A clean
# result is not proof of safety. Suppress known findings with `ignore` (finding ids, path globs, or "rule:NAME") or an
# inline marker on the line: secret-scan:ignore, pragma: allowlist secret, or gitleaks:allow.
import fnmatch, hashlib, math, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _sandbox

s = Server("secret-scan", "0.1.0")
MAX_FILE_BYTES = 1024 * 1024
MAX_TEXT_CHARS = 1024 * 1024
MAX_LINE = 20000
SKIP_DIRS = (".git", "node_modules", "vendor", "venv", ".venv", "__pycache__", "dist", "build", ".next", ".nuxt", "target", ".tox", ".mypy_cache",
             ".pytest_cache", "site-packages", "Pods", "bower_components", ".terraform", "coverage", ".idea", ".gradle", ".svn", ".hg")
SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tiff", ".pdf", ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".jar", ".war",
            ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp3", ".mp4", ".mov", ".avi", ".wav", ".ogg", ".webm", ".pyc", ".pyo", ".so", ".dll", ".exe", ".dylib",
            ".class", ".o", ".a", ".bin", ".dat", ".db", ".sqlite", ".sqlite3", ".map", ".psd", ".ai", ".lock", ".svg"}
ALLOW_MARKERS = ("secret-scan:ignore", "pragma: allowlist secret", "gitleaks:allow")

SPECIFIC = [
    ("private-key-block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"), 0),
    ("aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[A-Z0-9]{16}\b"), 0),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b"), 0),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"), 0),
    ("slack-webhook", re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{16,}"), 0),
    ("stripe-key", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"), 0),
    ("stripe-webhook-secret", re.compile(r"\bwhsec_[A-Za-z0-9]{16,}\b"), 0),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*"), 0),
]
GENERIC = re.compile(r"""(?P<key>[A-Za-z0-9_.\-]*(?:secret|token|passw(?:or)?d|passwd|api[_-]?key|apikey|access[_-]?key|private[_-]?key|auth[_-]?key|credential)[A-Za-z0-9_.\-]*)["']?\s*[:=]\s*["']?(?P<val>[^\s"'`,;#]{16,})""", re.I)
PLACEHOLDER = re.compile(r"example|your[_-]|<|>|\$\{|\{\{|%\(|changeme|change-me|placeholder|xxxx|\*\*\*|dummy|redacted|replace|insert|process\.env|os\.environ|getenv|"
                         r"null|none|undefined|^(?:true|false)$", re.I)


def entropy(t):
    if not t:
        return 0.0
    n = len(t)
    return -sum(c / n * math.log2(c / n) for c in (t.count(ch) for ch in set(t)))


def _looks_secret(val):
    if PLACEHOLDER.search(val) or re.search(r"[()\[\]{}$]", val) or re.match(r"(?:https?:|\.{1,2}/|/)", val, re.I):
        return False
    if not re.search(r"\d", val) or not re.search(r"[A-Za-z]", val):
        return False
    return entropy(val) >= 3.5


def preview(v):
    return f"{v[:4]}... (len {len(v)})"


def _fid(file, rule, val):
    return hashlib.sha256(f"{file}|{rule}|{val}".encode("utf-8", "replace")).hexdigest()[:12]


def scan_lines(text, file, ignore_ids, ignore_globs, ignore_rules, cap):
    found, suppressed = [], 0
    for ln, line in enumerate(text.splitlines(), 1):
        if len(line) > MAX_LINE:
            line = line[:MAX_LINE]
        if not line.strip() or any(m in line for m in ALLOW_MARKERS):
            continue
        spans, hits = [], []
        for rule, rx, grp in SPECIFIC:
            for m in rx.finditer(line):
                spans.append(m.span())
                hits.append((rule, m.group(grp), None))
        for m in GENERIC.finditer(line):
            a, b = m.span("val")
            if any(a < e and b > st for st, e in spans):
                continue
            if _looks_secret(m["val"]):
                hits.append(("generic-high-entropy-assignment", m["val"], m["key"]))
        for rule, val, key in hits:
            fid = _fid(file, rule, val)
            if fid in ignore_ids or rule in ignore_rules or any(fnmatch.fnmatch(file, g) for g in ignore_globs):
                suppressed += 1
                continue
            f = {"file": file, "line": ln, "rule": rule, "preview": preview(val), "id": fid}
            if key:
                f["key_name"] = key[:60]
            found.append(f)
            if len(found) >= cap:
                return found, suppressed, True
    return found, suppressed, False


def _ignore_sets(ignore):
    if ignore is None:
        return set(), [], set()
    if not isinstance(ignore, list) or not all(isinstance(x, str) for x in ignore) or len(ignore) > 500:
        raise ValueError("ignore must be a list of up to 500 strings (finding ids, path globs, or 'rule:NAME')")
    ids = {x for x in ignore if re.fullmatch(r"[0-9a-f]{12}", x)}
    rules = {x[5:] for x in ignore if x.startswith("rule:")}
    globs = [x for x in ignore if x not in ids and not x.startswith("rule:")]
    return ids, globs, rules


def _cap(n):
    if not isinstance(n, int) or isinstance(n, bool) or not 1 <= n <= 500:
        raise ValueError("max_findings must be a whole number from 1 to 500")
    return n


def _summary(found):
    by = {}
    for f in found:
        by[f["rule"]] = by.get(f["rule"], 0) + 1
    return by


NOTE = ("Heuristic scan of the working tree only (not git history): expect some false positives and misses. "
        "Values are never shown; rotate any real secret found, do not just delete it.")
PROP_IGN = {"type": "array", "items": {"type": "string"}, "description": "baseline: finding ids, path globs (e.g. tests/*) or 'rule:NAME' to suppress"}


@s.tool("scan_text", "Scan a piece of text for secrets (private key blocks, AWS, GitHub, Slack, Stripe-style keys, JWTs, high-entropy values next to "
                     "key-like names). Returns line numbers, rule names and redacted previews only.",
        {"text": {"type": "string"}, "ignore": PROP_IGN, "max_findings": {"type": "integer"}}, ["text"])
def scan_text(text, ignore=None, max_findings=100):
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    if len(text) > MAX_TEXT_CHARS:
        raise ValueError(f"text too large (limit {MAX_TEXT_CHARS} characters)")
    ids, globs, rules = _ignore_sets(ignore)
    found, supp, trunc = scan_lines(text, "<text>", ids, globs, rules, _cap(max_findings))
    return {"findings": found, "count": len(found), "by_rule": _summary(found), "suppressed_by_baseline": supp, "truncated": trunc, "note": NOTE}


@s.tool("scan_path", "Scan a file or folder inside the allowed root for secrets. Skips binary/large files and vendor/build folders (node_modules, .git, "
                     "venv, dist...). Bounded by max_files (default 500, max 2000) and max_findings. Output is redacted: location, rule, first 4 chars + length.",
        {"path": {"type": "string", "description": "file or folder, default '.'"}, "ignore": PROP_IGN, "max_files": {"type": "integer"},
         "max_findings": {"type": "integer"}}, [])
def scan_path(path=".", ignore=None, max_files=500, max_findings=100):
    if not isinstance(max_files, int) or isinstance(max_files, bool) or not 1 <= max_files <= 2000:
        raise ValueError("max_files must be a whole number from 1 to 2000")
    cap = _cap(max_findings)
    ids, globs, rules = _ignore_sets(ignore)
    full = _sandbox.safe_path(path)
    if not os.path.exists(full):
        raise ValueError(f"no such file or folder: {path}")
    if os.path.isfile(full):
        candidates = iter([(os.path.relpath(full, _sandbox.root()), full)])
        walked_all = True
    else:
        candidates = _sandbox.walk(path, max_files=20000, skip_dirs=SKIP_DIRS)
        walked_all = False
    found, supp, scanned, skipped, truncated, seen = [], 0, 0, {"binary": 0, "large": 0, "extension": 0, "unreadable": 0}, False, 0
    for rel, fp in candidates:
        seen += 1
        if os.path.splitext(fp)[1].lower() in SKIP_EXT or fp.lower().endswith(".min.js"):
            skipped["extension"] += 1
            continue
        try:
            if os.path.getsize(fp) > MAX_FILE_BYTES:
                skipped["large"] += 1
                continue
            with open(fp, "rb") as fh:
                data = fh.read(MAX_FILE_BYTES + 1)
        except OSError:
            skipped["unreadable"] += 1
            continue
        if b"\0" in data[:4096]:
            skipped["binary"] += 1
            continue
        if scanned >= max_files:
            truncated = True
            break
        scanned += 1
        got, sp, hit_cap = scan_lines(data.decode("utf-8", "replace"), rel, ids, globs, rules, cap - len(found))
        found += got
        supp += sp
        if hit_cap:
            truncated = True
            break
    if not walked_all and seen >= 20000:
        truncated = True
    return {"path": path, "files_scanned": scanned, "skipped": skipped, "findings": found, "count": len(found), "by_rule": _summary(found),
            "suppressed_by_baseline": supp, "truncated": truncated, "note": NOTE}


if __name__ == "__main__":
    s.run()
