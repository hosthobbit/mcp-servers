#!/usr/bin/env python3
"""MCP server: identify a local project's licence from LICENSE text and package.json / pyproject.toml / Cargo.toml, and explain SPDX licences."""
# NOT LEGAL ADVICE. Limits: licence files are recognised by phrase fingerprints of the standard texts (MIT, Apache-2.0,
# GPL-2.0/3.0, LGPL-2.0/2.1/3.0, AGPL-3.0, BSD-2/3-Clause, ISC, MPL-2.0, Unlicense, CC0-1.0), not a full text diff:
# edited or custom licences may be reported as unknown or as the nearest standard text, and dual-licence files may show
# only the first match. Only the project root is read (no node_modules or dependency licences, no network). pyproject
# and Cargo need Python 3.11+ (tomllib). The SPDX table is a short summary written from general knowledge for orientation;
# check https://spdx.org/licenses/ and the licence text itself, and ask a lawyer for real decisions.
import os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _sandbox

s = Server("licence-check", "0.1.0")
DISCLAIMER = "Not legal advice. This is an automated, heuristic summary; read the licence text and consult a lawyer for decisions."
SPDX_SOURCE = "https://spdx.org/licenses/"
MAX_LICENCE_BYTES = 300 * 1024


def norm(t):
    return re.sub(r"\s+", " ", re.sub(r"[^a-z0-9]+", " ", t.lower())).strip()


# (spdx id, required normalised phrases, label). Checked in order; GNU titles use full title + date so they cannot be confused.
FINGERPRINTS = [
    ("AGPL-3.0", ["gnu affero general public license version 3 19 november 2007"]),
    ("LGPL-3.0", ["gnu lesser general public license version 3 29 june 2007"]),
    ("LGPL-2.1", ["gnu lesser general public license version 2 1 february 1999"]),
    ("LGPL-2.0", ["gnu library general public license version 2 june 1991"]),
    ("GPL-3.0", ["gnu general public license version 3 29 june 2007"]),
    ("GPL-2.0", ["gnu general public license version 2 june 1991"]),
    ("Apache-2.0", ["apache license version 2 0", "terms and conditions for use reproduction and distribution"]),
    ("MPL-2.0", ["mozilla public license version 2 0"]),
    ("Unlicense", ["this is free and unencumbered software released into the public domain"]),
    ("CC0-1.0", ["cc0 1 0 universal"]),
    ("ISC", ["permission to use copy modify and or distribute this software for any purpose with or without fee is hereby granted"]),
    ("MIT", ["permission is hereby granted free of charge to any person obtaining a copy of this software",
             "the above copyright notice and this permission notice shall be included in all copies or substantial portions of the software"]),
]
NOTICES = [  # short per-file notices: weaker evidence
    ("AGPL-3.0", "gnu affero general public license as published by the free software foundation either version 3"),
    ("LGPL-3.0", "gnu lesser general public license as published by the free software foundation either version 3"),
    ("LGPL-2.1", "gnu lesser general public license as published by the free software foundation either version 2 1"),
    ("GPL-3.0", "gnu general public license as published by the free software foundation either version 3"),
    ("GPL-2.0", "gnu general public license as published by the free software foundation either version 2"),
]
BSD_BASE = "redistribution and use in source and binary forms with or without modification are permitted provided that the following conditions are met"


def identify(text):
    n = norm(text)
    best = None
    for spdx, phrases in FINGERPRINTS:
        if all(p in n for p in phrases):
            pos = n.find(phrases[0])
            if best is None or pos < best[0]:
                best = (pos, spdx, "high", phrases[0][:70])
    if best and best[1] in ("MIT",) and BSD_BASE in n:
        best = None  # unusual mixed text; fall through to BSD check
    if best:
        return {"spdx": best[1], "confidence": best[2], "evidence": f"standard text phrase: '{best[3]}...'"}
    if BSD_BASE in n:
        if "all advertising materials mentioning features" in n:
            return {"spdx": "BSD-4-Clause", "confidence": "medium", "evidence": "BSD conditions with advertising clause"}
        if "neither the name of" in n or "may be used to endorse or promote" in n or "names of its contributors" in n:
            return {"spdx": "BSD-3-Clause", "confidence": "high", "evidence": "BSD conditions with non-endorsement clause"}
        return {"spdx": "BSD-2-Clause", "confidence": "high", "evidence": "BSD conditions without non-endorsement clause"}
    for spdx, phrase in NOTICES:
        if phrase in n:
            return {"spdx": spdx, "confidence": "medium", "evidence": "short licence notice, not the full text"}
    return {"spdx": None, "confidence": "none", "evidence": "no known licence text fingerprint matched"}


# ---- SPDX table (summary for orientation only) ----
def _e(name, cat, copyleft, patent, proprietary, obligations):
    return {"name": name, "category": cat, "copyleft": copyleft, "patent_grant": patent, "use_in_closed_source": proprietary, "obligations": obligations}


SPDX = {
    "MIT": _e("MIT License", "permissive", "none", False, "yes", ["keep the copyright notice and licence text in copies or substantial portions"]),
    "ISC": _e("ISC License", "permissive", "none", False, "yes", ["keep the copyright and permission notice"]),
    "BSD-2-Clause": _e("BSD 2-Clause 'Simplified' License", "permissive", "none", False, "yes", ["keep the copyright notice, conditions and disclaimer in source and binary distributions"]),
    "BSD-3-Clause": _e("BSD 3-Clause 'New' or 'Revised' License", "permissive", "none", False, "yes",
                       ["keep the notice, conditions and disclaimer", "do not use the authors' names to endorse your product without permission"]),
    "Apache-2.0": _e("Apache License 2.0", "permissive", "none", True, "yes",
                     ["include the licence and NOTICE file contents", "state significant changes you made", "keep copyright/patent/attribution notices",
                      "patent licence ends for you if you sue over the software's patents"]),
    "0BSD": _e("BSD Zero Clause License", "permissive", "none", False, "yes", ["no conditions beyond the disclaimer"]),
    "Unlicense": _e("The Unlicense", "public domain dedication", "none", False, "yes", ["none; dedicates the work to the public domain (legal effect varies by country)"]),
    "CC0-1.0": _e("Creative Commons Zero v1.0 Universal", "public domain dedication", "none", False, "yes",
                  ["none; waives rights where possible", "explicitly does not grant patent rights"]),
    "BSL-1.0": _e("Boost Software License 1.0", "permissive", "none", False, "yes", ["keep the notice in source copies (not needed in binaries)"]),
    "MPL-2.0": _e("Mozilla Public License 2.0", "weak copyleft (file level)", "weak", True, "yes, but changes to MPL-covered files must be shared under MPL",
                  ["share source of modified MPL files when distributing", "keep notices", "your own separate files can stay under other licences"]),
    "EPL-2.0": _e("Eclipse Public License 2.0", "weak copyleft", "weak", True, "yes, with conditions on the covered code", ["share source of modifications to covered code", "keep notices"]),
    "LGPL-2.1": _e("GNU Lesser General Public License v2.1", "weak copyleft (library level)", "weak", False, "yes if you only link to the library, with conditions",
                   ["share source of changes to the library", "allow users to replace/relink the library", "keep notices"]),
    "LGPL-3.0": _e("GNU Lesser General Public License v3.0", "weak copyleft (library level)", "weak", True, "yes if you only link to the library, with conditions",
                   ["share source of changes to the library", "allow users to replace/relink; watch for anti-lock-down rules", "keep notices"]),
    "GPL-2.0": _e("GNU General Public License v2.0", "strong copyleft", "strong", False, "no: distributed combined works must be GPL-2.0 compatible",
                  ["provide source of the whole combined work when distributing", "keep notices and licence", "no extra restrictions"]),
    "GPL-3.0": _e("GNU General Public License v3.0", "strong copyleft", "strong", True, "no: distributed combined works must be released under GPL-3.0",
                  ["provide source of the whole combined work when distributing", "installation information for consumer devices", "keep notices and licence", "no extra restrictions"]),
    "AGPL-3.0": _e("GNU Affero General Public License v3.0", "network copyleft", "network", True, "no: also applies when users interact with it over a network",
                   ["as GPL-3.0, plus offer source to users of a modified version you run as a network service"]),
    "CC-BY-4.0": _e("Creative Commons Attribution 4.0", "permissive (content, not software)", "none", False, "yes", ["give attribution, link the licence, indicate changes", "not recommended for software"]),
}
SPDX_ALIASES = {"APACHE-2.0": "Apache-2.0", "APACHE 2.0": "Apache-2.0", "APACHE-2": "Apache-2.0", "APACHE2": "Apache-2.0", "APACHE": "Apache-2.0", "MIT LICENSE": "MIT",
                "GPLV3": "GPL-3.0", "GPLV2": "GPL-2.0", "LGPLV3": "LGPL-3.0", "AGPLV3": "AGPL-3.0", "BSD-3": "BSD-3-Clause", "BSD-2": "BSD-2-Clause", "LGPL-2.1+": "LGPL-2.1",
                "UNLICENSE": "Unlicense", "MPL-2": "MPL-2.0", "LGPL-3.0+": "LGPL-3.0"}
_CANON = {k.upper(): k for k in SPDX}


def family(i):
    """Canonical id without -only / -or-later / + suffix, case-folded."""
    return re.sub(r"(-only|-or-later|\+)$", "", i.strip(), flags=re.I).upper()


def lookup(i):
    raw = i.strip()
    fam = family(raw)
    key = SPDX_ALIASES.get(fam) or _CANON.get(fam) or SPDX_ALIASES.get(raw.upper())
    variant = "or-later" if re.search(r"(-or-later|\+)$", raw, re.I) else ("only" if re.search(r"-only$", raw, re.I) else None)
    return key, variant


def expr_ids(expr):
    return [t for t in re.split(r"\s+(?:OR|AND|WITH)\s+|[()]|\s*/\s*", expr.strip(), flags=re.I) if t and t.strip()]


@s.tool("spdx_info", "Plain summary of an SPDX licence id (or expression like 'MIT OR Apache-2.0'): category, copyleft strength, patent grant, "
                     "use in closed-source software, main obligations. Short built-in table; not legal advice.",
        {"id": {"type": "string", "description": "e.g. MIT, Apache-2.0, GPL-3.0-or-later, 'MIT OR Apache-2.0'"}}, ["id"])
def spdx_info(id):
    if not isinstance(id, str) or not id.strip():
        raise ValueError("id must be a non-empty string")
    if len(id) > 200:
        raise ValueError("id too long")
    out = []
    for tok in expr_ids(id):
        key, variant = lookup(tok)
        if key:
            d = {"id": key, "input": tok, **SPDX[key], "spdx_page": SPDX_SOURCE + key + ".html"}
            if variant:
                d["variant"] = variant + (" (you may also use later versions)" if variant == "or-later" else " (this version only)")
            out.append(d)
        else:
            out.append({"id": tok, "known": False, "note": "not in the built-in table; look it up at " + SPDX_SOURCE})
    if not any(x.get("known", True) for x in out):
        raise ValueError(f"unknown licence id {id!r}; known: {', '.join(sorted(SPDX))}")
    res = {"licences": out[:20], "disclaimer": DISCLAIMER}
    if re.search(r"\sOR\s", id, re.I):
        res["expression_note"] = "OR: the recipient may choose any one of the licences."
    if re.search(r"\sAND\s", id, re.I):
        res["expression_note"] = "AND: all listed licences apply together."
    return res


@s.tool("identify_text", "Identify which standard licence a pasted licence text is (phrase fingerprints; not a full text diff).",
        {"text": {"type": "string"}}, ["text"])
def identify_text(text):
    if not isinstance(text, str) or not text.strip():
        raise ValueError("text must be a non-empty string")
    if len(text) > MAX_LICENCE_BYTES:
        raise ValueError("text too large for a licence file")
    return {**identify(text), "disclaimer": DISCLAIMER}


# ---- project inspection ----
LICENCE_FILE = re.compile(r"^(licen[cs]e|copying|unlicen[cs]e)([-_.][A-Za-z0-9_.-]+)?$", re.I)
CLASSIFIERS = {
    "MIT License": "MIT", "Apache Software License": "Apache-2.0", "ISC License (ISCL)": "ISC", "BSD License": "BSD-3-Clause",
    "GNU General Public License v3 (GPLv3)": "GPL-3.0", "GNU General Public License v3 or later (GPLv3+)": "GPL-3.0-or-later",
    "GNU General Public License v2 (GPLv2)": "GPL-2.0", "GNU General Public License v2 or later (GPLv2+)": "GPL-2.0-or-later",
    "GNU Lesser General Public License v3 (LGPLv3)": "LGPL-3.0", "GNU Affero General Public License v3": "AGPL-3.0",
    "Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0", "The Unlicense (Unlicense)": "Unlicense",
}


def _rel(path, name):
    return os.path.normpath(os.path.join(path, name))


def _exists(path, name):
    try:
        return os.path.isfile(_sandbox.safe_path(_rel(path, name)))
    except ValueError:
        return False


def _toml(path, name, issues):
    try:
        import tomllib
    except ImportError:
        issues.append({"severity": "warning", "rule": "needs-python-3.11", "message": f"{name} not read: tomllib needs Python 3.11+"})
        return None
    try:
        return tomllib.loads(_sandbox.read_text(_rel(path, name), 1024 * 1024))
    except Exception as e:
        issues.append({"severity": "warning", "rule": "unreadable-manifest", "message": f"{name} could not be parsed: {str(e)[:100]}"})
        return None


def _declared(path, issues):
    out = []  # {"source", "value", "kind"}
    if _exists(path, "package.json"):
        import json
        try:
            pj = json.loads(_sandbox.read_text(_rel(path, "package.json"), 1024 * 1024))
        except Exception as e:
            pj = None
            issues.append({"severity": "warning", "rule": "unreadable-manifest", "message": f"package.json could not be parsed: {str(e)[:100]}"})
        if isinstance(pj, dict):
            lic = pj.get("license")
            if isinstance(lic, dict):
                lic = lic.get("type")
            if not lic and isinstance(pj.get("licenses"), list):
                lic = " OR ".join(str(x.get("type")) for x in pj["licenses"] if isinstance(x, dict) and x.get("type")) or None
                if lic:
                    issues.append({"severity": "info", "rule": "deprecated-field", "message": "package.json uses the deprecated 'licenses' array"})
            out.append({"source": "package.json", "value": lic if isinstance(lic, str) and lic else None, "private": bool(pj.get("private"))})
    if _exists(path, "pyproject.toml"):
        t = _toml(path, "pyproject.toml", issues)
        if isinstance(t, dict):
            proj = t.get("project", {}) if isinstance(t.get("project"), dict) else {}
            lic = proj.get("license")
            val = lic if isinstance(lic, str) else (lic.get("text") if isinstance(lic, dict) and lic.get("text") else None)
            note = None
            if isinstance(lic, dict) and lic.get("file"):
                note = f"license file reference: {lic['file']}"
            if val is None:
                for c in proj.get("classifiers", []) if isinstance(proj.get("classifiers"), list) else []:
                    if isinstance(c, str) and c.startswith("License :: "):
                        name = c.split("::")[-1].strip()
                        val = CLASSIFIERS.get(name) or val
                        if name == "OSI Approved":
                            continue
            poetry = t.get("tool", {}).get("poetry", {}) if isinstance(t.get("tool"), dict) and isinstance(t["tool"].get("poetry"), dict) else {}
            if val is None and isinstance(poetry.get("license"), str):
                val = poetry["license"]
            out.append({"source": "pyproject.toml", "value": val, "note": note})
    if _exists(path, "Cargo.toml"):
        t = _toml(path, "Cargo.toml", issues)
        if isinstance(t, dict):
            pkg = t.get("package", {}) if isinstance(t.get("package"), dict) else {}
            lic = pkg.get("license")
            note = None
            if isinstance(lic, dict) and lic.get("workspace"):
                note, lic = "inherits from the workspace Cargo.toml (not read)", None
            if pkg.get("license-file"):
                note = f"license-file = {pkg['license-file']}"
            out.append({"source": "Cargo.toml", "value": lic if isinstance(lic, str) and lic else None, "note": note})
    return out


@s.tool("check_project", "Detect a local project's licence: licence file(s) at the project root (fingerprinted), declared licences in package.json, "
                         "pyproject.toml and Cargo.toml, and problems (missing, unrecognised, conflicting). Root folder only; no network; not legal advice.",
        {"path": {"type": "string", "description": "project folder, default '.'"}}, [])
def check_project(path="."):
    base = _sandbox.safe_path(path)
    if not os.path.isdir(base):
        raise ValueError(f"not a folder: {path}")
    issues, files = [], []
    for name in sorted(os.listdir(base)):
        if LICENCE_FILE.match(name) and os.path.isfile(os.path.join(base, name)) and len(files) < 10:
            try:
                text = _sandbox.read_text(_rel(path, name), MAX_LICENCE_BYTES)
            except ValueError as e:
                files.append({"file": name, "spdx": None, "confidence": "none", "evidence": str(e)[:100]})
                continue
            first = next((ln.strip() for ln in text.splitlines() if ln.strip()), "")[:80]
            files.append({"file": name, **identify(text), "first_line": first})
    reuse = []
    lic_dir = os.path.join(base, "LICENSES")
    if os.path.isdir(lic_dir):
        reuse = sorted(os.path.splitext(n)[0] for n in os.listdir(lic_dir))[:20]
    declared = _declared(path, issues)
    dvals = [d for d in declared if d["value"]]
    detected = {f["spdx"] for f in files if f["spdx"]} | {r for r in reuse if lookup(r)[0]}
    detected_fam = {family(x) for x in detected}
    declared_ids = []
    for d in dvals:
        v = d["value"]
        if v.upper().startswith("SEE LICENSE IN") or v.upper() == "UNLICENSED":
            continue
        declared_ids += [(d["source"], i) for i in expr_ids(v)]
    # problems
    if not files and not reuse and not dvals:
        issues.append({"severity": "error", "rule": "no-licence", "message": "No licence file and no declared licence: by default all rights are reserved, so others have no permission to use the code."})
    elif not files and not reuse:
        issues.append({"severity": "warning", "rule": "no-licence-file", "message": "A licence is declared but there is no LICENSE/COPYING file to ship with the code."})
    if (files or reuse) and declared and not dvals:
        issues.append({"severity": "warning", "rule": "not-declared", "message": "A licence file exists but no manifest (" + ", ".join(d["source"] for d in declared) + ") declares it."})
    for d in declared:
        if d["value"] is None and dvals:
            issues.append({"severity": "info", "rule": "missing-in-manifest", "message": f"{d['source']} has no licence field while other manifests do."})
    for d in dvals:
        if d["value"].upper() == "UNLICENSED":
            issues.append({"severity": "warning" if (files or reuse) else "info", "rule": "unlicensed-declared",
                           "message": f"{d['source']} says UNLICENSED (proprietary)" + ("; but a licence file is present" if (files or reuse) else "") + (" - ok for a private package" if d.get("private") else "")})
        elif d["value"].upper().startswith("SEE LICENSE IN"):
            issues.append({"severity": "info", "rule": "see-licence-in", "message": f"{d['source']} points to a licence file: {d['value'][:80]}"})
    manifests_sets = {d["source"]: {family(i) for i in expr_ids(d["value"])} for d in dvals if not d["value"].upper().startswith("SEE LICENSE") and d["value"].upper() != "UNLICENSED"}
    uniq = {frozenset(v) for v in manifests_sets.values()}
    if len(uniq) > 1:
        issues.append({"severity": "error", "rule": "manifests-disagree", "message": "Manifests declare different licences: " + "; ".join(f"{k}: {next(d['value'] for d in dvals if d['source'] == k)}" for k in manifests_sets)})
    all_declared_fam = set().union(*manifests_sets.values()) if manifests_sets else set()
    prefix_ok = lambda df, x: df == x or (df in ("BSD", "APACHE") and x.startswith(df))
    if detected_fam and all_declared_fam:
        matched = [x for x in detected_fam if any(prefix_ok(df, x) for df in all_declared_fam)]
        if not matched:
            issues.append({"severity": "error", "rule": "file-vs-declaration", "message": f"Licence file(s) look like {', '.join(sorted(detected))} but manifests declare {', '.join(sorted(all_declared_fam))}."})
        else:
            for x in sorted(detected_fam - set(matched)):
                issues.append({"severity": "warning", "rule": "file-not-declared", "message": f"A licence file looks like {x} which is not in the declared licence(s)."})
            for df in sorted(all_declared_fam):
                if not any(prefix_ok(df, x) for x in detected_fam):
                    issues.append({"severity": "info", "rule": "declared-without-file", "message": f"{df} is declared but no matching licence text was found (ok if it is in an unrecognised file)."})
    for f in files:
        if f["spdx"] is None:
            issues.append({"severity": "warning", "rule": "unrecognised-licence-file", "message": f"{f['file']} did not match any known licence text (custom, edited, or a licence not in this tool's list)."})
        elif f["confidence"] == "medium":
            issues.append({"severity": "info", "rule": "partial-match", "message": f"{f['file']}: {f['evidence']}"})
    names = sorted({f["spdx"] for f in files if f["spdx"]} | {x for _, x in declared_ids})
    obligations = []
    for n_ in names[:6]:
        k, _ = lookup(n_)
        if k:
            obligations.append({"id": k, "category": SPDX[k]["category"], "use_in_closed_source": SPDX[k]["use_in_closed_source"]})
    order = {"error": 0, "warning": 1, "info": 2}
    issues.sort(key=lambda x: order[x["severity"]])
    return {"path": path, "licence_files": files, "reuse_licences_dir": reuse, "declared": declared, "issues": issues[:50], "summary": obligations,
            "ok": not any(i["severity"] in ("error", "warning") for i in issues), "disclaimer": DISCLAIMER}


if __name__ == "__main__":
    s.run()
