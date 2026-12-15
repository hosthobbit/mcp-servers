#!/usr/bin/env python3
"""MCP server: check requirements.txt, pyproject.toml and package.json for loose pins, URL deps, duplicates and missing lockfiles (offline)."""
import json, os, re, sys, tomllib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _sandbox

# HONEST LIMITS: static text checks only. No network, no package index lookups, NO vulnerability or licence claims:
# "pinned" does not mean "safe" and "ranged" does not mean "vulnerable". Pins in the manifest are not a substitute for a
# lockfile with hashes. Requirement parsing is a pragmatic subset of PEP 508 / npm semver; exotic syntax is reported as 'unparsed'.
s = Server("dependency-pin-check", "0.1.0")
MAX_FINDINGS = 100
PY_LOCKS = ["poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock", "pylock.toml"]
JS_LOCKS = ["package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"]
PY_DEV = {"pytest", "pytest-cov", "black", "flake8", "mypy", "ruff", "tox", "nox", "coverage", "isort", "pylint", "pre-commit", "sphinx", "hypothesis", "bandit", "pyright", "twine"}
JS_DEV = {"eslint", "jest", "mocha", "chai", "prettier", "typescript", "nodemon", "ts-node", "vitest", "webpack-cli", "cypress", "playwright", "husky", "lint-staged", "storybook", "nyc", "karma", "jasmine"}


def norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def finding(sev, code, pkg, spec, msg, where=""):
    f = {"severity": sev, "code": code, "package": pkg, "message": msg}
    if spec: f["spec"] = spec
    if where: f["where"] = where
    return f


PEP508 = re.compile(r"^\s*(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[(?P<extras>[^\]]*)\])?\s*(?P<rest>.*)$")


def classify_py(rest):
    """Return (kind, spec, marker) for the part of a requirement after the name."""
    rest = rest.strip()
    marker = ""
    if ";" in rest:
        rest, marker = (x.strip() for x in rest.split(";", 1))
    if rest.startswith("@"):
        return "url", rest[1:].strip(), marker
    rest = rest.strip("()")
    if not rest:
        return "unpinned", "", marker
    clauses = [c.strip() for c in rest.split(",") if c.strip()]
    if any("*" in c for c in clauses):
        return "wildcard", rest, marker
    if len(clauses) == 1 and re.match(r"^===?\s*[^\s=]", clauses[0]):
        return "pinned", rest, marker
    if all(re.match(r"^(!=|<=?|>=?|~=|==)", c) for c in clauses):
        return "ranged", rest, marker
    return "unparsed", rest, marker


def analyse_py_requirements(entries, where, dev_file=False, section_dev=False):
    """entries: list of (raw_requirement_string). Returns (findings, stats)."""
    f, seen = [], {}
    stats = {"total": 0, "pinned": 0, "loose": 0}
    for raw in entries:
        low = raw.strip().lower()
        if re.match(r"^(git\+|hg\+|svn\+|bzr\+|https?://|file:|ssh://|-e\s)", low) or low.startswith("./") or low.startswith("../"):
            stats["total"] += 1; stats["loose"] += 1
            eg = re.search(r"#egg=([A-Za-z0-9._-]+)", raw)
            f.append(finding("warn", "url-dependency", eg.group(1) if eg else "", raw[:120], "Installed from a URL/VCS/path, so version control and integrity depend on the remote; pin a commit hash or use a package index.", where))
            continue
        m = PEP508.match(raw)
        if not m:
            f.append(finding("info", "unparsed", "", raw[:120], "Could not parse this requirement.", where))
            continue
        name = m.group("name")
        kind, spec, marker = classify_py(m.group("rest"))
        stats["total"] += 1
        key = norm(name)
        if kind == "pinned":
            stats["pinned"] += 1
        else:
            stats["loose"] += 1
        msgs = {"unpinned": ("warn", "unpinned", "No version constraint: any version will be installed."),
                "ranged": ("warn", "ranged", "Version range, not an exact pin: installs can differ over time."),
                "wildcard": ("warn", "wildcard", "Wildcard version: matches many releases."),
                "url": ("warn", "url-dependency", "Installed from a direct URL; integrity depends on the remote."),
                "unparsed": ("info", "unparsed", "Version specifier not understood.")}
        if kind in msgs:
            sev, code, msg = msgs[kind]
            f.append(finding(sev, code, name, spec, msg, where))
        if key in seen:
            if seen[key] != marker:
                f.append(finding("info", "duplicate-different-markers", name, spec, "Listed more than once (with different environment markers).", where))
            else:
                f.append(finding("warn", "duplicate", name, spec, "Listed more than once; the later entry may conflict or be ignored.", where))
        seen[key] = marker
        if key in PY_DEV and not dev_file and not section_dev:
            f.append(finding("info", "dev-in-prod", name, spec, "Looks like a development/test tool in a production dependency list.", where))
    return f, stats


def parse_requirements_txt(text):
    lines, buf = [], ""
    for raw in text.splitlines():
        line = raw.rstrip()
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        line = buf + line
        buf = ""
        line = re.sub(r"(^|\s)#.*$", "", line).strip()
        if line:
            lines.append(line)
    entries, opts = [], []
    for ln in lines:
        if ln.startswith("-e ") or ln.startswith("--editable"):
            entries.append(ln)
        elif ln.startswith("-"):
            opts.append(ln)
        else:
            entries.append(re.sub(r"\s--hash=\S+", "", ln).strip())
    return entries, opts


def check_requirements_text(text, name="requirements.txt"):
    entries, opts = parse_requirements_txt(text)
    dev = bool(re.search(r"(dev|test|lint|docs|ci)", os.path.basename(name), re.I))
    f, stats = analyse_py_requirements(entries, name, dev_file=dev)
    for o in opts:
        if re.match(r"^(-r|-c|--requirement|--constraint)\b", o):
            f.append(finding("info", "include", "", o[:80], "Includes another file; check it separately (not followed)." , name))
        elif re.match(r"^--(extra-)?index-url|^-i\b|^--find-links|^-f\b", o):
            f.append(finding("info", "custom-index", "", o[:80], "Custom package source: confirm it is trusted.", name))
    return f, stats


def check_pyproject_text(text, name="pyproject.toml"):
    try:
        d = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise ValueError(f"invalid TOML: {e}")
    f, stats = [], {"total": 0, "pinned": 0, "loose": 0}
    def merge(res, st):
        f.extend(res)
        for k in stats: stats[k] += st[k]
    proj = d.get("project", {})
    if proj.get("dependencies"): merge(*analyse_py_requirements(proj["dependencies"], name + " [project.dependencies]"))
    for grp, deps in (proj.get("optional-dependencies") or {}).items():
        merge(*analyse_py_requirements(deps, f"{name} [project.optional-dependencies.{grp}]", section_dev=True))
    for grp, deps in (d.get("dependency-groups") or {}).items():
        merge(*analyse_py_requirements([x for x in deps if isinstance(x, str)], f"{name} [dependency-groups.{grp}]", section_dev=True))
    for i, req in enumerate((d.get("build-system") or {}).get("requires") or []):
        res, st = analyse_py_requirements([req], name + " [build-system.requires]", section_dev=True)
        f.extend(x for x in res if x["code"] in ("url-dependency", "wildcard"))  # build requirements are often ranged on purpose
    poetry = (d.get("tool") or {}).get("poetry") or {}
    def poetry_deps(table, where, dev):
        seen = {}
        for pkg, spec in (table or {}).items():
            if pkg.lower() == "python":
                continue
            stats["total"] += 1
            key = norm(pkg)
            vers = spec if isinstance(spec, str) else (spec.get("version") if isinstance(spec, dict) else None)
            if isinstance(spec, dict) and any(k in spec for k in ("git", "url", "path")):
                stats["loose"] += 1
                f.append(finding("warn", "url-dependency", pkg, str({k: v for k, v in spec.items() if k in ("git", "url", "path", "rev", "tag", "branch")})[:120], "Installed from git/URL/path; pin a rev or use a package index.", where))
                if "git" in spec and not spec.get("rev") and not spec.get("tag"):
                    f.append(finding("warn", "git-unpinned", pkg, "", "Git dependency without rev/tag follows a moving branch.", where))
                continue
            if isinstance(spec, list):
                stats["loose"] += 1
                f.append(finding("info", "multiple-constraints", pkg, "", "Multiple constraint entries; check each.", where))
                continue
            v = (vers or "").strip()
            if v in ("", "*") or "*" in v:
                stats["loose"] += 1
                f.append(finding("warn", "wildcard", pkg, v, "Wildcard version.", where))
            elif re.match(r"^=?=?\s*\d", v) and not re.search(r"[,<>^~]", v):
                stats["pinned"] += 1
            else:
                stats["loose"] += 1
                f.append(finding("warn", "ranged", pkg, v, "Range (caret/tilde/inequality), not an exact pin: the lockfile is what pins it.", where))
            if key in PY_DEV and not dev:
                f.append(finding("info", "dev-in-prod", pkg, v, "Looks like a development/test tool in a production dependency list.", where))
    poetry_deps(poetry.get("dependencies"), name + " [tool.poetry.dependencies]", False)
    poetry_deps(poetry.get("dev-dependencies"), name + " [tool.poetry.dev-dependencies]", True)
    for g, t in (poetry.get("group") or {}).items():
        poetry_deps((t or {}).get("dependencies"), f"{name} [tool.poetry.group.{g}.dependencies]", g != "main")
    return f, stats, bool(proj or poetry or d.get("dependency-groups"))


def _dupe_pairs(pairs):
    d, dup = {}, []
    for k, v in pairs:
        if k in d: dup.append(k)
        d[k] = v
    if dup: d["__duplicate_keys__"] = dup
    return d


NPM_URL = re.compile(r"^(git\+|git://|git@|github:|gitlab:|bitbucket:|gist:|https?://|file:|link:|ssh://)|^[\w.-]+/[\w.-]+(#.*)?$", re.I)


def check_package_json_text(text, name="package.json"):
    try:
        d = json.loads(text, object_pairs_hook=_dupe_pairs)
    except ValueError as e:
        raise ValueError(f"invalid JSON: {e}")
    if not isinstance(d, dict):
        raise ValueError("package.json must be a JSON object")
    f, stats = [], {"total": 0, "pinned": 0, "loose": 0}
    sections = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]
    seen = {}
    for sec in sections:
        tbl = d.get(sec)
        if tbl is None: continue
        if not isinstance(tbl, dict):
            f.append(finding("info", "unparsed", "", "", f"{sec} is not an object.", name)); continue
        for dk in tbl.get("__duplicate_keys__", []):
            f.append(finding("warn", "duplicate", dk, "", f"Key repeated inside {sec}; JSON keeps only the last.", f"{name} [{sec}]"))
        for pkg, spec in tbl.items():
            if pkg == "__duplicate_keys__": continue
            where = f"{name} [{sec}]"
            spec = spec if isinstance(spec, str) else str(spec)
            v = spec.strip()
            if sec != "peerDependencies": stats["total"] += 1
            seen.setdefault(pkg, []).append(sec)
            if sec == "peerDependencies":
                continue  # peer ranges are normal; only duplicates are checked
            if v.startswith(("workspace:", "npm:")):
                stats["loose"] += 1
                f.append(finding("info", "alias-or-workspace", pkg, v, "Alias/workspace reference; resolved elsewhere.", where)); continue
            if NPM_URL.match(v):
                stats["loose"] += 1
                f.append(finding("warn", "url-dependency", pkg, v[:120], "Installed from git/URL/path; use a commit hash or a registry version.", where))
                if re.match(r"^(git|github|gitlab|bitbucket)", v, re.I) or re.match(r"^[\w.-]+/[\w.-]+$", v):
                    if "#" not in v: f.append(finding("warn", "git-unpinned", pkg, v[:120], "Git dependency without a #commit/tag follows a moving branch.", where))
            elif v in ("", "*", "latest", "x") or re.search(r"(^|[.\s])[xX*]($|[.\s])", v):
                stats["loose"] += 1
                f.append(finding("warn", "wildcard", pkg, v, "Wildcard / latest: any version can be installed.", where))
            elif re.fullmatch(r"=?v?\d+\.\d+\.\d+(-[\w.-]+)?(\+[\w.-]+)?", v):
                stats["pinned"] += 1
            else:
                stats["loose"] += 1
                f.append(finding("warn", "ranged", pkg, v, "Range (^, ~, >=, ...), not an exact pin: the lockfile is what pins it.", where))
            if sec == "dependencies" and (pkg in JS_DEV or pkg.startswith("@types/")):
                f.append(finding("info", "dev-in-prod", pkg, v, "Looks like a development/test tool or type package in dependencies.", where))
    for pkg, secs in seen.items():
        if len(secs) > 1 and not (set(secs) == {"peerDependencies", "devDependencies"}):
            f.append(finding("warn", "duplicate", pkg, "", f"Listed in more than one section: {', '.join(secs)}.", name))
    for dk in d.get("__duplicate_keys__", []):
        f.append(finding("warn", "duplicate", dk, "", "Top-level key repeated in package.json.", name))
    has_deps = any(isinstance(d.get(x), dict) and len(d[x]) for x in sections[:3])
    return f, stats, has_deps


def _summ(findings, stats, files, extra=None):
    order = {"warn": 0, "info": 1}
    findings = sorted(findings, key=lambda x: order.get(x["severity"], 2))
    counts = {}
    for x in findings: counts[x["code"]] = counts.get(x["code"], 0) + 1
    r = {"files_checked": files, "dependencies": stats, "finding_counts": counts, "findings": findings[:MAX_FINDINGS], "truncated": len(findings) > MAX_FINDINGS,
         "note": "Static check only: no network, no vulnerability or licence information. Pinned does not mean safe."}
    if extra: r.update(extra)
    return r


def _lock_findings(base, names, ecosystem):
    return [n for n in names if os.path.exists(os.path.join(base, n))]


@s.tool("check_requirements",
        "Check a requirements.txt file (inside the sandbox) for unpinned/ranged/wildcard versions, git/URL dependencies, duplicate entries and dev tools mixed into production requirements. Offline.",
        {"path": {"type": "string"}}, ["path"])
def check_requirements(path):
    f, st = check_requirements_text(_sandbox.read_text(path), path)
    return _summ(f, st, [path])


@s.tool("check_pyproject",
        "Check a pyproject.toml (PEP 621 [project], dependency-groups and Poetry tables) for loose pins, URL/git dependencies, duplicates and dev/prod mixing. Offline; lockfile presence is checked next to the file.",
        {"path": {"type": "string"}}, ["path"])
def check_pyproject(path):
    f, st, has = check_pyproject_text(_sandbox.read_text(path), path)
    locks = _lock_findings(os.path.dirname(_sandbox.safe_path(path)), PY_LOCKS, "py")
    if has and st["total"] and not locks:
        f.append(finding("warn", "missing-lockfile", "", "", f"No lockfile found next to the file (looked for {', '.join(PY_LOCKS)}).", path))
    return _summ(f, st, [path], {"lockfiles_found": locks})


@s.tool("check_package_json",
        "Check a package.json for ranged/wildcard/latest versions, git/URL dependencies, duplicates, dev tools in dependencies and a missing lockfile. Offline.",
        {"path": {"type": "string"}}, ["path"])
def check_package_json(path):
    f, st, has = check_package_json_text(_sandbox.read_text(path), path)
    locks = _lock_findings(os.path.dirname(_sandbox.safe_path(path)), JS_LOCKS, "js")
    if has and not locks:
        f.append(finding("warn", "missing-lockfile", "", "", f"No lockfile found next to package.json (looked for {', '.join(JS_LOCKS)}).", path))
    return _summ(f, st, [path], {"lockfiles_found": locks})


@s.tool("check_project",
        "Check a project folder: finds requirements*.txt, pyproject.toml and package.json at its top level, runs all checks and reports lockfile presence. Offline; no vulnerability data.",
        {"path": {"type": "string", "description": "folder, default '.'"}}, [])
def check_project(path="."):
    base = _sandbox.safe_path(path)
    if not os.path.isdir(base):
        raise ValueError(f"not a folder: {path}")
    names = sorted(os.listdir(base))
    rel = lambda n: os.path.normpath(os.path.join(path, n))
    f, files = [], []
    stats = {"total": 0, "pinned": 0, "loose": 0}
    def add(res, st):
        f.extend(res)
        for k in stats: stats[k] += st[k]
    py_has = js_has = False
    reqs_all_pinned = True
    for n in names:
        if re.fullmatch(r"requirements[\w.-]*\.txt", n) and os.path.isfile(os.path.join(base, n)):
            res, st = check_requirements_text(_sandbox.read_text(rel(n)), n)
            add(res, st); files.append(n)
            py_has = py_has or st["total"] > 0
            if st["loose"]: reqs_all_pinned = False
    if "pyproject.toml" in names:
        res, st, has = check_pyproject_text(_sandbox.read_text(rel("pyproject.toml")), "pyproject.toml")
        add(res, st); files.append("pyproject.toml"); py_has = py_has or (has and st["total"] > 0)
    if "package.json" in names:
        res, st, has = check_package_json_text(_sandbox.read_text(rel("package.json")), "package.json")
        add(res, st); files.append("package.json"); js_has = has
    py_locks, js_locks = _lock_findings(base, PY_LOCKS, "py"), _lock_findings(base, JS_LOCKS, "js")
    if py_has and not py_locks and not (reqs_all_pinned and any(n.startswith("requirements") for n in files)):
        f.append(finding("warn", "missing-lockfile", "", "", f"Python dependencies without a lockfile or fully pinned requirements file (looked for {', '.join(PY_LOCKS)}).", path))
    if js_has and not js_locks:
        f.append(finding("warn", "missing-lockfile", "", "", f"package.json dependencies without a lockfile (looked for {', '.join(JS_LOCKS)}).", path))
    if not files:
        f.append(finding("info", "nothing-found", "", "", "No requirements*.txt, pyproject.toml or package.json at the top level of this folder.", path))
    return _summ(f, stats, files, {"lockfiles_found": py_locks + js_locks})


if __name__ == "__main__":
    s.run()
