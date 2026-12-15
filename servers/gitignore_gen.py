#!/usr/bin/env python3
"""MCP server: generate .gitignore files from built-in stack templates and find files in a folder that should probably be ignored."""
# Limits: templates are short, hand-written starting points (not the full github/gitignore collection) - review them.
# check_ignore_risks reads only the folder you point it at (inside MCP_ROOT) and its .gitignore files; it uses its own
# basic implementation of gitignore matching (root + nested .gitignore, negation, anchoring, dir-only, ** and [] globs).
# It does NOT read .git/info/exclude or your global ignore file, and cannot tell whether a file is already tracked or
# committed: an already-tracked file stays tracked even if a pattern would now ignore it. It never reads file contents.
import os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _sandbox

s = Server("gitignore-gen", "0.1.0")

TEMPLATES = {
    "python": ("Python projects", ["__pycache__/", "*.py[cod]", "*.so", "build/", "dist/", "*.egg-info/", ".eggs/", "wheels/", ".venv/", "venv/",
                                   ".pytest_cache/", ".mypy_cache/", ".ruff_cache/", ".tox/", ".nox/", ".coverage", "htmlcov/", ".ipynb_checkpoints/"]),
    "node": ("Node.js / JavaScript / TypeScript", ["node_modules/", "npm-debug.log*", "yarn-debug.log*", "yarn-error.log*", "pnpm-debug.log*", ".npm/",
                                                    ".eslintcache", ".cache/", ".parcel-cache/", "coverage/", ".nyc_output/", "*.tsbuildinfo",
                                                    ".yarn/cache/", ".yarn/install-state.gz", ".pnp.*"]),
    "wordpress": ("WordPress site or plugin/theme repo", ["# Track your own theme/plugin code; keep WordPress core, uploads and config out.",
                                                           "wp-config.php", "/wp-content/uploads/", "/wp-content/cache/", "/wp-content/upgrade/",
                                                           "/wp-content/backup-db/", "/wp-content/blogs.dir/", "/wp-content/advanced-cache.php",
                                                           "/wp-content/object-cache.php", "/wp-content/wp-cache-config.php", "debug.log", "*.sql", "*.sql.gz",
                                                           "# Optionally ignore all plugins except your own:", "# /wp-content/plugins/*", "# !/wp-content/plugins/my-plugin/"]),
    "unity": ("Unity game projects (keep *.meta files tracked)", ["[Ll]ibrary/", "[Tt]emp/", "[Oo]bj/", "[Bb]uild/", "[Bb]uilds/", "[Ll]ogs/", "[Uu]ser[Ss]ettings/",
                                                                  "[Mm]emoryCaptures/", ".vs/", ".gradle/", "ExportedObj/", "*.csproj", "*.sln", "*.suo", "*.user",
                                                                  "*.userprefs", "*.pidb", "*.apk", "*.aab", "*.unitypackage", "crashlytics-build.properties", "sysinfo.txt"]),
    "expo-react-native": ("Expo / React Native apps", ["node_modules/", ".expo/", ".expo-shared/", "dist/", "web-build/", "npm-debug.*", "*.jks", "*.p8", "*.p12", "*.key",
                                                       "*.mobileprovision", ".metro-health-check*", ".env*.local", "ios/Pods/", "ios/build/", "android/build/",
                                                       "android/app/build/", "android/.gradle/", "android/local.properties", ".cxx/", "*.hprof", "*.xcuserstate",
                                                       "xcuserdata/", "DerivedData/", ".kotlin/", "# If you use Expo prebuild (managed workflow), also ignore:", "# /ios", "# /android"]),
    "macos": ("macOS system files", [".DS_Store", ".AppleDouble", ".LSOverride", "._*", ".Spotlight-V100", ".Trashes", ".fseventsd", ".TemporaryItems", ".DocumentRevisions-V100"]),
    "linux": ("Linux desktop leftovers", ["*~", ".fuse_hidden*", ".directory", ".Trash-*", ".nfs*"]),
    "windows": ("Windows system files", ["Thumbs.db", "ehthumbs.db", "Desktop.ini", "$RECYCLE.BIN/", "*.lnk", "*.stackdump"]),
    "editors": ("Editor and IDE files", [".idea/", "*.iml", ".vscode/*", "!.vscode/extensions.json", "*.swp", "*.swo", "*~", ".project", ".classpath", ".settings/",
                                         "*.sublime-workspace", ".history/"]),
    "secrets-env": ("Secrets and environment files (example files stay tracked)", [".env", ".env.*", "!.env.example", "!.env.sample", "!.env.template", "*.pem", "*.key",
                                                                                   "*.p12", "*.pfx", "*.jks", "*.keystore", "id_rsa", "id_rsa.*", "id_ed25519", "id_ed25519.*",
                                                                                   "credentials.json", "service-account*.json", "*.secret", "*.secrets", ".htpasswd"]),
    "build-outputs": ("Common build output folders", ["dist/", "build/", "out/", ".next/", ".nuxt/", ".output/", ".svelte-kit/", ".turbo/", "coverage/", "*.tsbuildinfo",
                                                      "# Rust / Maven / Gradle:", "target/", "*.log", "logs/"]),
}
ALIASES = {"py": "python", "python3": "python", "js": "node", "javascript": "node", "typescript": "node", "ts": "node", "nodejs": "node", "npm": "node",
           "wp": "wordpress", "react-native": "expo-react-native", "expo": "expo-react-native", "rn": "expo-react-native", "reactnative": "expo-react-native",
           "mac": "macos", "osx": "macos", "win": "windows", "editor": "editors", "ide": "editors", "vscode": "editors", "jetbrains": "editors",
           "secrets": "secrets-env", "env": "secrets-env", "dotenv": "secrets-env", "secrets/env": "secrets-env", "secret": "secrets-env",
           "build": "build-outputs", "builds": "build-outputs", "build-output": "build-outputs", "dist": "build-outputs"}


def _stack(name):
    k = str(name).strip().lower()
    k = ALIASES.get(k, k)
    if k not in TEMPLATES:
        raise ValueError(f"unknown stack {name!r}; valid: {', '.join(TEMPLATES)} (aliases: {', '.join(sorted(ALIASES))})")
    return k


# ---------------- gitignore matching (basic, own implementation) ----------------
class Rule:
    __slots__ = ("neg", "dir_only", "anchored", "rx", "text")

    def __init__(self, neg, dir_only, anchored, rx, text):
        self.neg, self.dir_only, self.anchored, self.rx, self.text = neg, dir_only, anchored, rx, text


def glob_regex(pat):
    out, i, n = [], 0, len(pat)
    while i < n:
        c = pat[i]
        if c == "*":
            if pat.startswith("**", i):
                if pat.startswith("**/", i) and (i == 0 or pat[i - 1] == "/"):
                    out.append("(?:.*/)?")
                    i += 3
                    continue
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
            i += 1
        elif c == "?":
            out.append("[^/]")
            i += 1
        elif c == "[":
            j = i + 1
            if j < n and pat[j] in "!^":
                j += 1
            if j < n and pat[j] == "]":
                j += 1
            while j < n and pat[j] != "]":
                j += 1
            if j >= n:
                out.append(re.escape(c))
                i += 1
            else:
                body = pat[i + 1:j]
                neg = body[:1] in ("!", "^") and body != ""
                if neg:
                    body = body[1:]
                body = body.replace("\\", "\\\\")
                out.append("[" + ("^" if neg else "") + body + "]")
                i = j + 1
        elif c == "\\" and i + 1 < n:
            out.append(re.escape(pat[i + 1]))
            i += 2
        else:
            out.append(re.escape(c))
            i += 1
    return "".join(out)


def parse_rules(text):
    rules = []
    for line in text.splitlines():
        line = re.sub(r"(?<!\\)[ \t]+$", "", line.rstrip("\r\n"))
        if not line or line.startswith("#"):
            continue
        neg = line.startswith("!")
        if neg:
            line = line[1:]
        elif line.startswith("\\#"):
            line = line[1:]
        if line.startswith("\\!"):
            line = line[1:]
        dir_only = line.endswith("/")
        if dir_only:
            line = line.rstrip("/")
        anchored = "/" in line
        line = line.lstrip("/")
        if not line:
            continue
        try:
            rules.append(Rule(neg, dir_only, anchored, re.compile(glob_regex(line) + r"\Z"), ("!" if neg else "") + line + ("/" if dir_only else "")))
        except re.error:
            continue
    return rules


def _rule_hits(rule, rel, is_dir):
    if rule.dir_only and not is_dir:
        return False
    return bool(rule.rx.match(rel if rule.anchored else rel.rsplit("/", 1)[-1]))


def verdict(rel, is_dir, rulesets):
    """rulesets: list of (base, rules) ordered shallow to deep. Returns (ignored, rule_text) for this exact path only."""
    res = (False, None)
    for base, rules in rulesets:
        if base:
            if not rel.startswith(base + "/"):
                continue
            sub = rel[len(base) + 1:]
        else:
            sub = rel
        for r in rules:
            if _rule_hits(r, sub, is_dir):
                res = (not r.neg, r.text)
    return res


def is_ignored(rel, is_dir, rulesets):
    """Git semantics: a path is ignored if it, or any parent directory, is ignored (parents cannot be re-included)."""
    parts = rel.split("/")
    for i in range(1, len(parts) + 1):
        ign, rule = verdict("/".join(parts[:i]), is_dir if i == len(parts) else True, rulesets)
        if ign:
            return True, rule
    return False, None


# ---------------- tools ----------------
@s.tool("list_stacks", "List the available .gitignore stack templates, their descriptions and accepted aliases.")
def list_stacks():
    return {"stacks": [{"name": k, "description": d, "patterns": len([x for x in l if not x.startswith("#")])} for k, (d, l) in TEMPLATES.items()],
            "aliases": ALIASES}


@s.tool("generate_gitignore", "Build a .gitignore from stack names (see list_stacks), de-duplicated, with a section header per stack. "
                              "Returns text only; nothing is written to disk. Templates are starting points, not exhaustive.",
        {"stacks": {"type": "array", "items": {"type": "string"}, "description": "e.g. ['node','macos','secrets-env']; a comma-separated string is also accepted"}},
        ["stacks"])
def generate_gitignore(stacks):
    if isinstance(stacks, str):
        stacks = [x for x in stacks.split(",") if x.strip()]
    if not isinstance(stacks, list) or not stacks:
        raise ValueError("stacks must be a non-empty list of stack names")
    if len(stacks) > 20:
        raise ValueError("too many stacks (limit 20)")
    names = []
    for st in stacks:
        k = _stack(st)
        if k not in names:
            names.append(k)
    seen, out = set(), ["# Generated by gitignore-gen: review before committing."]
    for k in names:
        desc, lines = TEMPLATES[k]
        block = []
        for ln in lines:
            if ln.startswith("#"):
                block.append(ln)
            elif ln not in seen:
                seen.add(ln)
                block.append(ln)
        if any(not b.startswith("#") for b in block):
            out += ["", f"# --- {k}: {desc} ---"] + block
    notes = []
    if "secrets-env" not in names:
        notes.append("Consider adding 'secrets-env' so .env files and private keys are never committed.")
    if "unity" in names:
        notes.append("Unity: keep the *.meta files tracked; they are not ignored here.")
    text = "\n".join(out) + "\n"
    return {"stacks": names, "gitignore": text, "line_count": text.count("\n"), "notes": notes}


ENV_SAFE_SUFFIX = ("example", "sample", "template", "dist", "defaults", "schema")
RISK_DIRS = {
    "node_modules": ("dependencies", "medium"), "__pycache__": ("python bytecode cache", "low"), ".venv": ("python virtualenv", "medium"),
    "venv": ("python virtualenv", "medium"), ".pytest_cache": ("test cache", "low"), ".mypy_cache": ("type-checker cache", "low"),
    ".ruff_cache": ("linter cache", "low"), ".tox": ("tox environments", "low"), ".next": ("Next.js build output", "medium"),
    ".nuxt": ("Nuxt build output", "medium"), ".expo": ("Expo local state", "low"), "dist": ("build output", "medium"), "build": ("build output", "medium"),
    "coverage": ("coverage reports", "low"), ".gradle": ("Gradle cache", "medium"), "Pods": ("CocoaPods dependencies", "medium"),
    "DerivedData": ("Xcode build data", "medium"), ".terraform": ("Terraform providers/state cache", "medium"), ".idea": ("JetBrains IDE settings", "low"),
    ".vscode": ("VS Code settings", "low"), ".cache": ("cache folder", "low"), ".turbo": ("Turborepo cache", "low"), ".parcel-cache": ("Parcel cache", "low"),
}
RISK_FILES = [
    (re.compile(r"^\.env(\..+)?$"), "environment file (may hold secrets)", "high", ".env"),
    (re.compile(r"\.(pem|key|p12|pfx|jks|keystore|ppk)$", re.I), "key or certificate file", "high", "*.pem / *.key"),
    (re.compile(r"^id_(rsa|dsa|ecdsa|ed25519)$"), "SSH private key", "high", "id_*"),
    (re.compile(r"^(credentials|service-?account.*)\.json$", re.I), "credentials JSON", "high", "credentials.json"),
    (re.compile(r"^(\.htpasswd|\.netrc)$"), "password/credentials file", "high", ".htpasswd"),
    (re.compile(r"\.tfstate(\.backup)?$"), "Terraform state (can contain secrets)", "high", "*.tfstate*"),
    (re.compile(r"\.(sqlite3?|db)$", re.I), "local database file", "medium", "*.sqlite"),
    (re.compile(r"^\.DS_Store$"), "macOS Finder file", "low", ".DS_Store"),
    (re.compile(r"^(Thumbs\.db|ehthumbs\.db|[Dd]esktop\.ini)$"), "Windows system file", "low", "Thumbs.db"),
    (re.compile(r"\.(pyc|pyo)$"), "python bytecode", "low", "*.py[cod]"),
    (re.compile(r"(\.sw[po]|~)$"), "editor swap/backup file", "low", "*.swp"),
    (re.compile(r"\.log$"), "log file", "low", "*.log"),
]


def _classify_file(name):
    m = re.match(r"^\.env(?:\.(.+))?$", name)
    if m and m.group(1) and m.group(1).split(".")[-1].lower() in ENV_SAFE_SUFFIX:
        return None
    for rx, kind, sev, sugg in RISK_FILES:
        if rx.search(name):
            return kind, sev, sugg
    return None


@s.tool("check_ignore_risks", "Walk a folder (inside the allowed root) and list files/folders that should probably be git-ignored "
                              "(.env files, keys, node_modules, caches, build output, .DS_Store, large files) and say whether the current "
                              ".gitignore files already cover them. Never reads file contents; cannot tell if a file is already tracked.",
        {"path": {"type": "string", "description": "project folder, default '.'"}, "large_mb": {"type": "number", "description": "flag unignored files above this size (default 5)"},
         "max_findings": {"type": "integer"}}, [])
def check_ignore_risks(path=".", large_mb=5, max_findings=100):
    if not isinstance(large_mb, (int, float)) or isinstance(large_mb, bool) or large_mb <= 0:
        raise ValueError("large_mb must be a positive number")
    if not isinstance(max_findings, int) or isinstance(max_findings, bool) or not 1 <= max_findings <= 500:
        raise ValueError("max_findings must be 1-500")
    base = _sandbox.safe_path(path)
    if not os.path.isdir(base):
        raise ValueError(f"not a folder: {path}")
    root = _sandbox.root()
    rel_base = os.path.relpath(base, root)
    rel_base = "" if rel_base == "." else rel_base

    def load(sub):
        try:
            return parse_rules(_sandbox.read_text(os.path.join(rel_base, sub, ".gitignore") if sub else os.path.join(rel_base or ".", ".gitignore"), 256 * 1024))
        except (ValueError, OSError):
            return None
    top = load("")
    rulesets = [("", top)] if top else []
    findings, covered, covered_examples, scanned, truncated, ignored_dirs = [], 0, [], 0, False, 0
    stack = [("", rulesets)]
    limit_bytes = int(large_mb * 1024 * 1024)
    max_entries = 20000
    while stack:
        sub, rs = stack.pop()
        try:
            entries = sorted(os.scandir(os.path.join(base, sub) if sub else base), key=lambda e: e.name)
        except OSError:
            continue
        subdirs = []
        for e in entries:
            if e.name == ".git" or e.is_symlink():
                continue
            scanned += 1
            if scanned > max_entries:
                truncated = True
                break
            rel = f"{sub}/{e.name}" if sub else e.name
            isdir = e.is_dir(follow_symlinks=False)
            ign, rule = verdict(rel, isdir, [(b, r) for b, r in rs])
            if isdir:
                risk = RISK_DIRS.get(e.name)
                if risk:
                    if ign:
                        covered += 1
                        covered_examples.append({"path": rel + "/", "kind": risk[0], "rule": rule}) if len(covered_examples) < 10 else None
                    elif len(findings) < max_findings:
                        findings.append({"path": rel + "/", "kind": risk[0], "severity": risk[1], "ignored": False, "suggest": e.name + "/"})
                    continue  # never descend into dependency/cache folders
                if ign:
                    ignored_dirs += 1
                    continue
                subdirs.append(rel)
            else:
                c = _classify_file(e.name)
                if c is None and not ign:
                    try:
                        if e.stat(follow_symlinks=False).st_size > limit_bytes:
                            c = (f"large file (over {large_mb:g} MB)", "medium", rel)
                    except OSError:
                        pass
                if c is None:
                    continue
                if ign:
                    covered += 1
                    covered_examples.append({"path": rel, "kind": c[0], "rule": rule}) if len(covered_examples) < 10 else None
                elif len(findings) < max_findings:
                    findings.append({"path": rel, "kind": c[0], "severity": c[1], "ignored": False, "suggest": c[2]})
        if truncated:
            break
        for d in reversed(subdirs):
            nested = load(d)
            stack.append((d, rs + [(d, nested)] if nested else rs))
    order = {"high": 0, "medium": 1, "low": 2}
    findings.sort(key=lambda f: (order[f["severity"]], f["path"]))
    return {"folder": rel_base or ".", "gitignore_found": bool(top is not None), "not_covered": findings, "not_covered_count": len(findings),
            "covered_count": covered, "covered_examples": covered_examples, "ignored_folders_skipped": ignored_dirs,
            "suggested_patterns": sorted({f["suggest"] for f in findings}), "entries_scanned": scanned, "truncated": truncated or len(findings) >= max_findings,
            "limits": "Only .gitignore files in this folder tree are read (not .git/info/exclude or global ignores); tracked files are not detected; contents never read."}


if __name__ == "__main__":
    s.run()
