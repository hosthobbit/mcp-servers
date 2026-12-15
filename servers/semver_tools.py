#!/usr/bin/env python3
"""MCP server: parse, compare, bump, sort and range-match version numbers (SemVer + npm ranges, PEP 440 subset)."""
# Limits: SemVer 2.0.0 is strict (no leading zeros). Ranges: npm "caret/tilde/x-range/hyphen/||/comparator" subset
# (no dist-tags such as "latest", no "npm:" aliases, no git/URL specs). PEP 440: epoch, release, a/b/rc, post, dev,
# local (ignored in comparisons); operators == != <= >= < > ~= and ==X.* wildcards; no "===" and no legacy versions.
# Bump is SemVer only. Not a package-manager resolver: it never reads lock files or the network.
import os, re, sys
from collections import namedtuple
from functools import cmp_to_key
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server

s = Server("semver-tools", "0.1.0")
MAX_LIST = 500
V = namedtuple("V", "major minor patch pre build")
_ID = r"(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)"
SEMVER_RE = re.compile(rf"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-({_ID}(?:\.{_ID})*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$")


def parse_sv(text):
    if not isinstance(text, str):
        raise ValueError("version must be a string")
    t = text.strip()
    if t[:1] in ("v", "=") :
        t = t[1:].strip()
    m = SEMVER_RE.match(t)
    if not m:
        raise ValueError(f"not a valid SemVer version: {text!r} (need MAJOR.MINOR.PATCH, no leading zeros)")
    return V(int(m[1]), int(m[2]), int(m[3]), tuple(m[4].split(".")) if m[4] else (), tuple(m[5].split(".")) if m[5] else ())


def sv_str(v):
    return f"{v.major}.{v.minor}.{v.patch}" + ("-" + ".".join(v.pre) if v.pre else "") + ("+" + ".".join(v.build) if v.build else "")


def _prekey(pre):
    return [(0, int(i), "") if i.isdigit() else (1, 0, i) for i in pre]


def sv_cmp(a, b):
    ka, kb = (a.major, a.minor, a.patch), (b.major, b.minor, b.patch)
    if ka != kb:
        return -1 if ka < kb else 1
    if not a.pre and not b.pre:
        return 0
    if not a.pre:
        return 1
    if not b.pre:
        return -1
    la, lb = _prekey(a.pre), _prekey(b.pre)
    return (la > lb) - (la < lb)


# ---------------- npm ranges ----------------
LOW = ("0",)  # lowest prerelease: X.Y.Z-0 (used for exclusive upper bounds, like npm)
XR = r"[xX*]|0|[1-9]\d*"
PARTIAL = re.compile(rf"^[v=]*({XR})(?:\.({XR})(?:\.({XR})(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?)?)?$")
NOTHING = ("<", V(0, 0, 0, LOW, ()))


def _partial(tok):
    m = PARTIAL.match(tok)
    if not m:
        raise ValueError(f"cannot parse range part {tok!r}")
    nums = []
    for g in m.group(1, 2, 3):
        nums.append(None if g is None or g in "xX*" else int(g))
    # once a wildcard appears, everything after it is a wildcard too
    for i in range(3):
        if nums[i] is None:
            for j in range(i, 3):
                nums[j] = None
            break
    pre = tuple(m[4].split(".")) if m[4] and nums[2] is not None else ()
    return nums[0], nums[1], nums[2], pre


def _v(M, m, p, pre=()):
    return V(M, m, p, tuple(pre), ())


def _desugar(op, part):
    M, m, p, pre = part
    if M is None:
        return [NOTHING] if op in (">", "<") else []
    if op == "^":
        if m is None:
            return [(">=", _v(M, 0, 0)), ("<", _v(M + 1, 0, 0, LOW))]
        if p is None:
            hi = _v(M + 1, 0, 0, LOW) if M > 0 else _v(0, m + 1, 0, LOW)
            return [(">=", _v(M, m, 0)), ("<", hi)]
        hi = _v(M + 1, 0, 0, LOW) if M > 0 else (_v(0, m + 1, 0, LOW) if m > 0 else _v(0, 0, p + 1, LOW))
        return [(">=", _v(M, m, p, pre)), ("<", hi)]
    if op == "~":
        if m is None:
            return [(">=", _v(M, 0, 0)), ("<", _v(M + 1, 0, 0, LOW))]
        return [(">=", _v(M, m, p or 0, pre)), ("<", _v(M, m + 1, 0, LOW))]
    if op in ("", "="):
        if m is None:
            return [(">=", _v(M, 0, 0)), ("<", _v(M + 1, 0, 0, LOW))]
        if p is None:
            return [(">=", _v(M, m, 0)), ("<", _v(M, m + 1, 0, LOW))]
        return [("=", _v(M, m, p, pre))]
    if op == ">":
        if m is None:
            return [(">=", _v(M + 1, 0, 0))]
        if p is None:
            return [(">=", _v(M, m + 1, 0))]
        return [(">", _v(M, m, p, pre))]
    if op == ">=":
        return [(">=", _v(M, m or 0, p or 0, pre))]
    if op == "<":
        return [("<", _v(M, m or 0, p or 0, pre if p is not None else LOW))]
    if op == "<=":
        if m is None:
            return [("<", _v(M + 1, 0, 0, LOW))]
        if p is None:
            return [("<", _v(M, m + 1, 0, LOW))]
        return [("<=", _v(M, m, p, pre))]
    raise ValueError(f"unknown operator {op!r}")


def parse_npm_range(rng):
    """Return a list of comparator sets (OR of ANDs); each comparator is (op, V)."""
    if not isinstance(rng, str):
        raise ValueError("range must be a string")
    if len(rng) > 500:
        raise ValueError("range too long")
    sets = []
    for alt in rng.split("||"):
        alt = alt.strip()
        comps = []
        h = re.fullmatch(r"(\S+)\s+-\s+(\S+)", alt)
        if h:
            lo = _partial(h[1])
            comps += [(">=", _v(lo[0] or 0, lo[1] or 0, lo[2] or 0, lo[3]))] if lo[0] is not None else []
            hi = _partial(h[2])
            if hi[0] is not None:
                comps += _desugar("<=", hi)
        else:
            alt = re.sub(r"(>=|<=|>|<|=|\^|~>|~)\s+", r"\1", alt)
            for tok in alt.split():
                m = re.match(r"^(>=|<=|>|<|=|\^|~>|~)?(.*)$", tok)
                op = (m[1] or "").replace("~>", "~")
                if not m[2]:
                    raise ValueError(f"operator without version in {alt!r}")
                comps += _desugar(op, _partial(m[2]))
        sets.append(comps)
    return sets


def _op_ok(op, c, v):
    r = sv_cmp(v, c)
    return {"=": r == 0, ">": r > 0, ">=": r >= 0, "<": r < 0, "<=": r <= 0}[op]


def npm_match(sets, v, include_pre=False):
    for comps in sets:
        if not all(_op_ok(op, c, v) for op, c in comps):
            continue
        if v.pre and not include_pre:
            if not any(c.pre and (c.major, c.minor, c.patch) == (v.major, v.minor, v.patch) for _, c in comps):
                continue
        return True
    return False


# ---------------- PEP 440 subset ----------------
PEP_RE = re.compile(r"""^\s*v?(?:(\d+)!)?(\d+(?:\.\d+)*)
    (?:[-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?(\d+)?)?
    (?:(?:-(\d+))|(?:[-_.]?(post|rev|r)[-_.]?(\d+)?))?
    (?:[-_.]?(dev)[-_.]?(\d+)?)?
    (?:\+([a-z0-9]+(?:[-_.][a-z0-9]+)*))?\s*$""", re.I | re.X)
P = namedtuple("P", "epoch release pre post dev local")
_PRE_NAME = {"alpha": "a", "a": "a", "beta": "b", "b": "b", "c": "rc", "rc": "rc", "pre": "rc", "preview": "rc"}


def parse_pep(text):
    if not isinstance(text, str):
        raise ValueError("version must be a string")
    m = PEP_RE.match(text)
    if not m:
        raise ValueError(f"not a valid PEP 440 version: {text!r}")
    pre = (_PRE_NAME[m[3].lower()], int(m[4] or 0)) if m[3] else None
    post = int(m[5]) if m[5] else (int(m[7] or 0) if m[6] else None)
    dev = int(m[9] or 0) if m[8] else None
    return P(int(m[1] or 0), tuple(int(x) for x in m[2].split(".")), pre, post, dev, m[10].lower() if m[10] else None)


def pep_str(p):
    out = (f"{p.epoch}!" if p.epoch else "") + ".".join(map(str, p.release))
    if p.pre:
        out += f"{p.pre[0]}{p.pre[1]}"
    if p.post is not None:
        out += f".post{p.post}"
    if p.dev is not None:
        out += f".dev{p.dev}"
    return out + (f"+{p.local}" if p.local else "")


def _strip(rel):
    r = list(rel)
    while len(r) > 1 and r[-1] == 0:
        r.pop()
    return tuple(r)


def pep_key(p):
    INF, NINF = float("inf"), float("-inf")
    if p.pre is None and p.post is None and p.dev is not None:
        pre = (NINF, 0)
    elif p.pre is None:
        pre = (INF, 0)
    else:
        pre = ({"a": 0, "b": 1, "rc": 2}[p.pre[0]], p.pre[1])
    return (p.epoch, _strip(p.release), pre, NINF if p.post is None else p.post, INF if p.dev is None else p.dev)


def pep_cmp(a, b):
    ka, kb = pep_key(a), pep_key(b)
    return (ka > kb) - (ka < kb)


def _is_pre(p):
    return p.pre is not None or p.dev is not None


def _base(p):
    return (p.epoch, _strip(p.release))


SPEC_RE = re.compile(r"^\s*(~=|===|==|!=|<=|>=|<|>)\s*(\S+)\s*$")


def parse_pep_spec(spec):
    if not isinstance(spec, str):
        raise ValueError("specifier must be a string")
    out = []
    for part in [x for x in spec.split(",") if x.strip()]:
        m = SPEC_RE.match(part)
        if not m:
            raise ValueError(f"cannot parse PEP 440 specifier {part.strip()!r}")
        op, ver = m[1], m[2]
        if op == "===":
            raise ValueError("'===' (arbitrary equality) is not supported")
        wild = ver.endswith(".*")
        if wild:
            if op not in ("==", "!="):
                raise ValueError("'.*' wildcards only work with == and !=")
            ver = ver[:-2]
        pv = parse_pep(ver)
        if op == "~=" and len(pv.release) < 2:
            raise ValueError("~= needs at least two release segments, e.g. ~=1.4")
        out.append((op, pv, wild))
    return out


def pep_match(specs, cand, include_pre=False):
    if _is_pre(cand) and not include_pre and not any(_is_pre(v) for _, v, _ in specs):
        return False
    c = cand._replace(local=None)
    for op, v, wild in specs:
        v = v._replace(local=None)
        if op in ("==", "!=") and wild:
            n = len(v.release)
            rel = c.release + (0,) * max(0, n - len(c.release))
            ok = c.epoch == v.epoch and rel[:n] == v.release
            if ok != (op == "=="):
                return False
        elif op == "==":
            if pep_cmp(c, v) != 0:
                return False
        elif op == "!=":
            if pep_cmp(c, v) == 0:
                return False
        elif op == ">=":
            if pep_cmp(c, v) < 0:
                return False
        elif op == "<=":
            if pep_cmp(c, v) > 0:
                return False
        elif op == ">":
            if pep_cmp(c, v) <= 0 or (v.post is None and c.post is not None and _base(c) == _base(v)):
                return False
        elif op == "<":
            if pep_cmp(c, v) >= 0 or (not _is_pre(v) and _is_pre(c) and _base(c) == _base(v)):
                return False
        elif op == "~=":
            n = len(v.release) - 1
            rel = c.release + (0,) * max(0, n - len(c.release))
            if pep_cmp(c, v) < 0 or c.epoch != v.epoch or rel[:n] != v.release[:n]:
                return False
    return True


# ---------------- helpers ----------------
def _scheme(scheme, allowed):
    sc = (scheme or allowed[0]).lower()
    if sc not in allowed:
        raise ValueError(f"scheme must be one of {', '.join(allowed)}")
    return sc


def _versions(lst):
    if not isinstance(lst, list) or not lst:
        raise ValueError("versions must be a non-empty list of strings")
    if len(lst) > MAX_LIST:
        raise ValueError(f"too many versions (limit {MAX_LIST})")
    return lst


def _parse_any(v, scheme):
    return parse_sv(v) if scheme == "semver" else parse_pep(v)


def _cmp_any(a, b, scheme):
    return sv_cmp(a, b) if scheme == "semver" else pep_cmp(a, b)


_STR = {"semver": sv_str, "pep440": pep_str}
PROP_SCHEME = {"type": "string", "enum": ["semver", "pep440"], "description": "default semver"}
PROP_RSCHEME = {"type": "string", "enum": ["npm", "pep440"], "description": "range syntax; default npm"}


@s.tool("parse", "Parse a version string into its parts and its normalised form (semver strict, or PEP 440).",
        {"version": {"type": "string"}, "scheme": PROP_SCHEME}, ["version"])
def parse(version, scheme="semver"):
    sc = _scheme(scheme, ("semver", "pep440"))
    v = _parse_any(version, sc)
    d = dict(v._asdict())
    d = {k: (list(x) if isinstance(x, tuple) else x) for k, x in d.items()}
    d.update(scheme=sc, normalised=_STR[sc](v))
    if sc == "semver":
        d["is_prerelease"] = bool(v.pre)
    else:
        d["is_prerelease"] = _is_pre(v)
    return d


@s.tool("compare", "Compare two versions: returns -1, 0 or 1 (a<b, equal, a>b). Build metadata / local part is ignored.",
        {"a": {"type": "string"}, "b": {"type": "string"}, "scheme": PROP_SCHEME}, ["a", "b"])
def compare(a, b, scheme="semver"):
    sc = _scheme(scheme, ("semver", "pep440"))
    r = _cmp_any(_parse_any(a, sc), _parse_any(b, sc), sc)
    return {"result": r, "meaning": {-1: "a is older than b", 0: "equal precedence", 1: "a is newer than b"}[r]}


@s.tool("bump", "Bump a SemVer version: major, minor, patch, premajor, preminor, prepatch or prerelease (npm-style rules). "
                "Optional preid such as 'beta'. SemVer only.",
        {"version": {"type": "string"}, "part": {"type": "string", "enum": ["major", "minor", "patch", "premajor", "preminor", "prepatch", "prerelease"]},
         "preid": {"type": "string"}}, ["version", "part"])
def bump(version, part, preid=None):
    v = parse_sv(version)
    if preid is not None and not re.fullmatch(r"[0-9A-Za-z-]+", str(preid)):
        raise ValueError("preid may only contain letters, digits and hyphens")
    M, m, p, pre = v.major, v.minor, v.patch, v.pre
    first = [str(preid), "0"] if preid else ["0"]
    if part == "major":
        M, m, p, pre = (M, 0, 0, ()) if pre and m == 0 and p == 0 else (M + 1, 0, 0, ())
    elif part == "minor":
        M, m, p, pre = (M, m, 0, ()) if pre and p == 0 else (M, m + 1, 0, ())
    elif part == "patch":
        M, m, p, pre = (M, m, p, ()) if pre else (M, m, p + 1, ())
    elif part == "premajor":
        M, m, p, pre = M + 1, 0, 0, tuple(first)
    elif part == "preminor":
        M, m, p, pre = M, m + 1, 0, tuple(first)
    elif part == "prepatch":
        M, m, p, pre = M, m, p + 1, tuple(first)
    elif part == "prerelease":
        if not pre:
            p, pre = p + 1, tuple(first)
        else:
            ids = list(pre)
            if preid:
                if ids[0] == str(preid):
                    if len(ids) > 1 and ids[1].isdigit():
                        ids[1] = str(int(ids[1]) + 1)
                    else:
                        ids = [str(preid), "0"]
                else:
                    ids = [str(preid), "0"]
            else:
                for i in range(len(ids) - 1, -1, -1):
                    if ids[i].isdigit():
                        ids[i] = str(int(ids[i]) + 1)
                        break
                else:
                    ids.append("0")
            pre = tuple(ids)
    else:
        raise ValueError("part must be major, minor, patch, premajor, preminor, prepatch or prerelease")
    nv = V(M, m, p, pre, ())
    return {"from": sv_str(v), "part": part, "to": sv_str(nv), "note": "build metadata is dropped on bump"}


@s.tool("satisfies", "Does a version satisfy a range? scheme npm (caret, tilde, x-ranges, hyphen, ||, comparators) or pep440 "
                     "(==, !=, <=, >=, <, >, ~=, ==1.2.*, comma-separated). Prereleases only match when the range mentions one "
                     "(or include_prerelease is true), as npm and pip do.",
        {"version": {"type": "string"}, "range": {"type": "string"}, "scheme": PROP_RSCHEME, "include_prerelease": {"type": "boolean"}},
        ["version", "range"])
def satisfies(version, range, scheme="npm", include_prerelease=False):
    sc = _scheme(scheme, ("npm", "pep440"))
    if sc == "npm":
        ok = npm_match(parse_npm_range(range), parse_sv(version), include_prerelease)
    else:
        ok = pep_match(parse_pep_spec(range), parse_pep(version), include_prerelease)
    return {"satisfies": ok, "scheme": sc, "version": version, "range": range}


def _sorted(versions, sc, reverse=False):
    good, bad = [], []
    for raw in versions:
        try:
            good.append((_parse_any(raw, sc), raw))
        except ValueError as e:
            bad.append({"input": str(raw)[:80], "error": str(e)[:120]})
    good.sort(key=cmp_to_key(lambda x, y: _cmp_any(x[0], y[0], sc)), reverse=reverse)
    return good, bad


@s.tool("sort_versions", "Sort a list of versions (ascending by default). Invalid entries are reported separately, not dropped silently.",
        {"versions": {"type": "array", "items": {"type": "string"}}, "scheme": PROP_SCHEME, "descending": {"type": "boolean"}}, ["versions"])
def sort_versions(versions, scheme="semver", descending=False):
    sc = _scheme(scheme, ("semver", "pep440"))
    good, bad = _sorted(_versions(versions), sc, bool(descending))
    return {"sorted": [raw for _, raw in good], "invalid": bad[:50]}


@s.tool("max_satisfying", "Highest version in a list that satisfies a range (null if none). Invalid entries are listed, not guessed at.",
        {"versions": {"type": "array", "items": {"type": "string"}}, "range": {"type": "string"}, "scheme": PROP_RSCHEME,
         "include_prerelease": {"type": "boolean"}}, ["versions", "range"])
def max_satisfying(versions, range, scheme="npm", include_prerelease=False):
    sc = _scheme(scheme, ("npm", "pep440"))
    vs = _versions(versions)
    psc = "semver" if sc == "npm" else "pep440"
    rng = parse_npm_range(range) if sc == "npm" else parse_pep_spec(range)
    good, bad = _sorted(vs, psc, reverse=True)
    for v, raw in good:
        if (npm_match(rng, v, include_prerelease) if sc == "npm" else pep_match(rng, v, include_prerelease)):
            return {"max": raw, "invalid": bad[:50]}
    return {"max": None, "invalid": bad[:50]}


if __name__ == "__main__":
    s.run()
