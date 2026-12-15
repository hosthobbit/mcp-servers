#!/usr/bin/env python3
"""MCP server: parse, lint and count DNS lookups of an SPF record you supply, optionally resolving include/redirect through public DNS.

Offline by default: with resolve=false nothing leaves your machine and only the supplied text is analysed (so the lookup count is a
minimum). With resolve=true, include/redirect targets are fetched as TXT records through servers/_dns.py (public resolver, depth cap 10,
at most 30 queries, cycle guard). Limits: a/mx/ptr/exists are counted but not resolved (so the 10-host MX sub-limit and void-lookup
limit are only noted), macros (%{...}) are not expanded, no SPF evaluation of a real message, and flattening is only a preview.
"""
import ipaddress, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _dns

s = Server("spf-analyzer", "0.1.0")
LOOKUP_LIMIT = 10     # RFC 7208 section 4.6.4: https://www.rfc-editor.org/rfc/rfc7208#section-4.6.4 (not re-checked online in this build)
MX_HOST_LIMIT = 10    # same section: more than 10 MX/PTR names per mx/ptr lookup is a permerror
VOID_LIMIT = 2        # same section: void lookups (NXDOMAIN / no data) should not exceed 2
MAX_DEPTH = 10
QUERY_BUDGET = 30
MAX_LIST = 50
TXT_STRING_LIMIT = 255  # RFC 1035 character-string limit; longer TXT data must be split into several quoted strings
MECHS = ("all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists")
LOOKUP_MECHS = ("include", "a", "mx", "ptr", "exists")


def fetch_txt(domain, resolver="1.1.1.1"):
    """TXT strings for domain through _dns (tests replace this function). Raises _dns.DNSError."""
    return _dns.txt_records(domain, resolver)[0]


def _i(level, msg):
    return {"level": level, "message": msg}


# ---------------------------------------------------------------- parsing
def split_records(text):
    """Return (records, notes). Accepts raw text, quoted DNS strings ("a" "b" are joined) and one record per line."""
    if not isinstance(text, str) or not text.strip():
        raise ValueError("record text is required")
    if len(text) > 20000:
        raise ValueError("text too large (limit 20000 characters)")
    recs, notes = [], []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        q = re.findall(r'"([^"]*)"', line)
        if q:
            joined = "".join(q)
            if any(len(x) > TXT_STRING_LIMIT for x in q):
                notes.append(f"a quoted string is over {TXT_STRING_LIMIT} characters; DNS strings must be split into chunks of at most {TXT_STRING_LIMIT} (most DNS panels do this for you)")
        else:
            joined = line
        if re.match(r"^\s*v=spf1(\s|$)", joined, re.I):
            recs.append(joined.strip())
            if not q and len(joined) > TXT_STRING_LIMIT:
                notes.append(f"record is {len(joined)} characters, over {TXT_STRING_LIMIT}: publish it as several quoted strings in one TXT record (the receiver joins them without spaces)")
    if not recs:
        raise ValueError("no SPF record found: the text must contain a record starting with v=spf1")
    return recs, notes


def parse_record(rec):
    toks = rec.split()
    terms, mods, issues = [], {}, []
    for t in toks[1:]:
        if re.match(r"^[A-Za-z][A-Za-z0-9_.\-]*=", t):
            k, v = t.split("=", 1)
            k = k.lower()
            if k in ("redirect", "exp") and k in mods:
                issues.append(_i("error", f"modifier {k} appears more than once (permerror)"))
            mods.setdefault(k, v)
            continue
        m = re.match(r"^([+\-~?]?)([A-Za-z0-9]+)(.*)$", t)
        if not m or m.group(2).lower() not in MECHS:
            issues.append(_i("error", f"unknown or malformed term {t[:60]!r} (permerror)"))
            continue
        q, mech, rest = m.group(1) or "+", m.group(2).lower(), m.group(3)
        val = rest[1:] if rest.startswith(":") else rest
        cidr4 = cidr6 = None
        if mech in ("a", "mx"):
            cm = re.match(r"^(.*?)(?:/(\d{1,2}))?(?://(\d{1,3}))?$", val)
            val, cidr4, cidr6 = cm.group(1), cm.group(2), cm.group(3)
            if val.startswith("/"):
                val = ""
            if (cidr4 and int(cidr4) > 32) or (cidr6 and int(cidr6) > 128):
                issues.append(_i("error", f"invalid CIDR length in {t[:50]!r}"))
        if mech in ("ip4", "ip6"):
            try:
                (ipaddress.IPv6Network if mech == "ip6" else ipaddress.IPv4Network)(val, strict=False)
            except ValueError:
                issues.append(_i("error", f"invalid {mech} value {val[:50]!r}"))
        if mech in ("include", "exists") and not val:
            issues.append(_i("error", f"{mech} needs a domain"))
        term = {"qualifier": q, "mechanism": mech, "value": val or None}
        if cidr4 or cidr6:
            term["cidr"] = {"ipv4": cidr4, "ipv6": cidr6}
        terms.append(term)
    return {"terms": terms, "modifiers": mods, "issues": issues}


def _all_q(p):
    return next((t["qualifier"] for t in p["terms"] if t["mechanism"] == "all"), None)


def _node_lookups(p):
    """Lookup-causing items in one record: list of (kind, target)."""
    out = [(t["mechanism"], t["value"]) for t in p["terms"] if t["mechanism"] in LOOKUP_MECHS]
    if "redirect" in p["modifiers"] and _all_q(p) is None:
        out.append(("redirect", p["modifiers"]["redirect"]))
    return out


# ---------------------------------------------------------------- traversal
def walk(rec, domain=None, resolve=False, resolver="1.1.1.1"):
    """Count lookups; with resolve, recurse into include/redirect. Returns dict with nodes, counts, issues."""
    if resolve and resolver not in _dns.PUBLIC_RESOLVERS and resolver != "system":
        raise ValueError("resolver must be 1.1.1.1, 8.8.8.8, 9.9.9.9 or system")
    st = {"nodes": [], "counts": {k: 0 for k in LOOKUP_MECHS + ("redirect",)}, "issues": [], "queries": 0, "void": 0, "truncated": False, "depth_reached": 0, "ranges": []}
    cache = {}
    root = (domain or "").lower().rstrip(".") or None
    if root:
        try:
            root = _dns.normalise_name(root)
        except _dns.DNSError as e:
            raise ValueError(str(e))

    def visit(text, label, depth, stack):
        p = parse_record(text)
        st["depth_reached"] = max(st["depth_reached"], depth)
        look = _node_lookups(p)
        node = {"domain": label, "depth": depth, "lookups_here": len(look), "mechanisms": [f"{k}:{v}" if v else k for k, v in look][:20]}
        st["nodes"].append(node)
        if "redirect" in p["modifiers"] and _all_q(p) is not None:
            st["issues"].append(_i("info", f"[{label}] redirect= is ignored because the record has an 'all' mechanism"))
        for t in p["terms"]:
            if t["mechanism"] in ("ip4", "ip6"):
                st["ranges"].append({"range": t["value"], "qualifier": t["qualifier"], "via": label, "family": t["mechanism"]})
        for kind, target in look:
            st["counts"][kind] += 1
            if kind in ("include", "redirect") and resolve and target:
                descend(target.lower().rstrip("."), kind, depth + 1, stack + [label])

    def descend(target, kind, depth, stack):
        if "%" in target:
            st["issues"].append(_i("warn", f"{kind} target {target[:50]!r} uses macros and cannot be resolved here"))
            return
        if target in stack:
            st["issues"].append(_i("error", f"SPF loop: {kind} of {target} leads back to itself (permerror)"))
            return
        if depth > MAX_DEPTH:
            st["truncated"] = True
            st["issues"].append(_i("warn", f"depth cap of {MAX_DEPTH} reached at {target}; deeper includes were not followed"))
            return
        if target not in cache:
            if st["queries"] >= QUERY_BUDGET:
                st["truncated"] = True
                st["issues"].append(_i("warn", f"stopped after {QUERY_BUDGET} DNS queries; the count may be low"))
                return
            st["queries"] += 1
            try:
                cache[target] = [t for t in fetch_txt(target, resolver) if re.match(r"^\s*v=spf1(\s|$)", t, re.I)]
            except _dns.DNSError as e:
                cache[target] = None
                st["issues"].append(_i("warn", f"could not fetch {target}: {e}"))
        recs = cache[target]
        if recs is None:
            return
        if not recs:
            st["void"] += 1
            st["issues"].append(_i("error", f"{kind} target {target} has no SPF record (permerror)"))
            return
        if len(recs) > 1:
            st["issues"].append(_i("error", f"{target} publishes {len(recs)} SPF records; only one is allowed (permerror)"))
        visit(recs[0], target, depth, stack)

    visit(rec, root or "(supplied record)", 0, [root] if root else [])
    return st


# ---------------------------------------------------------------- tools
def parse_spf_impl(record):
    recs, notes = split_records(record)
    p = parse_record(recs[0])
    allq = _all_q(p)
    out = {"record": recs[0][:600], "valid": not any(i["level"] == "error" for i in p["issues"]), "terms": p["terms"][:MAX_LIST], "modifiers": p["modifiers"],
           "all_qualifier": allq, "mechanism_count": len(p["terms"]), "issues": p["issues"][:MAX_LIST], "notes": notes[:10]}
    if len(p["terms"]) > MAX_LIST:
        out["more_terms_not_shown"] = len(p["terms"]) - MAX_LIST
    if len(recs) > 1:
        out["warning"] = f"{len(recs)} SPF records were supplied; only the first is shown and publishing more than one is a permerror"
    return out


@s.tool("parse_spf", "Parse an SPF record (text you supply, offline): mechanisms with qualifiers, modifiers (redirect, exp), a/mx CIDR lengths, syntax errors. No DNS.",
        {"record": {"type": "string", "description": "e.g. v=spf1 ip4:192.0.2.0/24 include:_spf.example.org -all (quoted DNS strings are joined)"}}, ["record"])
def parse_spf(record):
    return parse_spf_impl(record)


def count_impl(record, domain=None, resolve=False, resolver="1.1.1.1"):
    recs, notes = split_records(record)
    st = walk(recs[0], domain, bool(resolve), resolver)
    total = sum(st["counts"].values())
    issues = list(st["issues"])
    if total > LOOKUP_LIMIT:
        issues.append(_i("error", f"{total} DNS-lookup terms; the limit is {LOOKUP_LIMIT} (receivers return permerror and SPF fails)"))
    elif total >= 8:
        issues.append(_i("warn", f"{total} of {LOOKUP_LIMIT} lookups used; little room for new senders"))
    mx_n = st["counts"]["mx"]
    if mx_n:
        issues.append(_i("info", f"{mx_n} mx mechanism(s): each costs 1 lookup here, but every mx also resolves its MX hosts' addresses, and more than {MX_HOST_LIMIT} MX hosts for one mechanism is a permerror (not resolved by this tool)"))
    if st["void"] > VOID_LIMIT:
        issues.append(_i("warn", f"{st['void']} void lookups (limit {VOID_LIMIT})"))
    out = {"mode": "resolved" if resolve else "offline", "lookups": total, "limit": LOOKUP_LIMIT, "over_limit": total > LOOKUP_LIMIT,
           "breakdown": {k: v for k, v in st["counts"].items() if v}, "tree": st["nodes"][:MAX_LIST], "dns_queries_made": st["queries"], "depth_reached": st["depth_reached"],
           "issues": issues[:MAX_LIST], "notes": notes[:10]}
    if not resolve:
        out["offline_note"] = "offline mode counts only the mechanisms written in the supplied text; include/redirect targets were NOT followed, so the true total is at least this number. Use resolve=true to follow them."
    else:
        out["resolve_note"] = f"include/redirect followed up to depth {MAX_DEPTH} and {QUERY_BUDGET} queries with a cycle guard; a/mx/ptr/exists are counted but not resolved."
    if st["truncated"]:
        out["truncated"] = True
    return out


@s.tool("count_lookups", "Count RFC 7208 DNS lookups (limit 10: include, a, mx, ptr, exists, redirect). resolve=false (default) counts only what is in the text and says so; resolve=true follows include/redirect via public DNS with a depth cap of 10 and a cycle guard.",
        {"record": {"type": "string"}, "domain": {"type": "string", "description": "optional domain the record belongs to (used for the loop guard)"},
         "resolve": {"type": "boolean", "description": "follow includes over DNS (default false = fully offline)"},
         "resolver": {"type": "string", "enum": list(_dns.PUBLIC_RESOLVERS) + ["system"]}}, ["record"])
def count_lookups(record, domain=None, resolve=False, resolver="1.1.1.1"):
    return count_impl(record, domain, resolve, resolver)


def lint_impl(record, domain=None, resolve=False, resolver="1.1.1.1"):
    recs, notes = split_records(record)
    issues = [_i("info", n) for n in notes]
    if len(recs) > 1:
        issues.append(_i("error", f"{len(recs)} SPF records supplied: a domain may publish only one (receivers return permerror); merge them into one"))
    rec = recs[0]
    p = parse_record(rec)
    issues += p["issues"]
    allq = _all_q(p)
    if allq == "+":
        issues.append(_i("error", "+all (or bare 'all') lets anyone send as this domain; use -all, or ~all while you are still testing"))
    elif allq == "?":
        issues.append(_i("warn", "?all (neutral) gives no protection; use ~all or -all"))
    elif allq == "~":
        issues.append(_i("info", "~all (softfail) is fine while testing or when DMARC enforces; -all is stricter and tells receivers to reject unlisted senders"))
    elif allq == "-":
        issues.append(_i("info", "-all (fail): strict. Make sure every legitimate sender is listed, and that forwarded mail is acceptable to you"))
    elif "redirect" not in p["modifiers"]:
        issues.append(_i("warn", "no 'all' mechanism or redirect: unmatched mail gets a neutral result; end with ~all or -all"))
    seen, after_all = {}, False
    for t in p["terms"]:
        key = (t["qualifier"], t["mechanism"], (t["value"] or "").lower(), str(t.get("cidr")))
        if key in seen:
            issues.append(_i("warn", f"duplicate mechanism {t['mechanism']}{':' + t['value'] if t['value'] else ''}; it only wastes space/lookups"))
        seen[key] = 1
        if after_all:
            issues.append(_i("warn", f"{t['mechanism']} comes after 'all' and is never evaluated"))
        if t["mechanism"] == "all":
            after_all = True
        if t["mechanism"] == "ptr":
            issues.append(_i("warn", "ptr is discouraged by RFC 7208 (slow, unreliable, burdens other servers); replace it with ip4/ip6/include"))
    includes = [t["value"].lower() for t in p["terms"] if t["mechanism"] == "include" and t["value"]]
    if len(includes) != len(set(includes)):
        issues.append(_i("warn", "the same include appears more than once"))
    if allq and "redirect" in p["modifiers"]:
        issues.append(_i("info", "redirect= is ignored when an 'all' mechanism is present"))
    if len(rec) > 450:
        issues.append(_i("warn", f"record is {len(rec)} characters; keep it under about 450 so the DNS answer fits in one UDP packet (and split strings at {TXT_STRING_LIMIT})"))
    cnt = count_impl(rec, domain, resolve, resolver)
    issues += [i for i in cnt["issues"] if i["level"] in ("error", "warn")]
    if not resolve:
        issues.append(_i("info", f"lookups counted offline: {cnt['lookups']} (minimum; includes not followed). Re-run with resolve=true for the real total."))
    errs = sum(1 for i in issues if i["level"] == "error")
    seen_msgs, uniq = set(), []
    for i in issues:
        if i["message"] not in seen_msgs:
            seen_msgs.add(i["message"]); uniq.append(i)
    return {"record": rec[:600], "errors": errs, "warnings": sum(1 for i in uniq if i["level"] == "warn"), "lookups": cnt["lookups"], "lookup_mode": cnt["mode"],
            "issues": uniq[:MAX_LIST], "note": "Lint of the supplied text per RFC 7208; it does not send mail or check that your senders are covered."}


@s.tool("lint", "Lint an SPF record: +all/?all/~all vs -all advice, duplicate mechanisms, ptr use, multiple SPF records, strings over 255 characters, mechanisms after 'all', and more than 10 DNS lookups (offline count unless resolve=true).",
        {"record": {"type": "string"}, "domain": {"type": "string"}, "resolve": {"type": "boolean"},
         "resolver": {"type": "string", "enum": list(_dns.PUBLIC_RESOLVERS) + ["system"]}}, ["record"])
def lint(record, domain=None, resolve=False, resolver="1.1.1.1"):
    return lint_impl(record, domain, resolve, resolver)


def flatten_impl(record, domain=None, resolve=False, resolver="1.1.1.1"):
    recs, notes = split_records(record)
    st = walk(recs[0], domain, bool(resolve), resolver)
    r4 = [x for x in st["ranges"] if x["family"] == "ip4"]
    r6 = [x for x in st["ranges"] if x["family"] == "ip6"]
    unresolved = []
    for n in st["nodes"]:
        for m in n["mechanisms"]:
            if m.split(":")[0] in ("a", "mx", "ptr", "exists"):
                unresolved.append(f"{m} (in {n['domain']})")
    if not resolve:
        unresolved += [f"include:{m.split(':', 1)[1]} (not followed offline)" for n in st["nodes"][:1] for m in n["mechanisms"] if m.startswith("include:")]
        unresolved += [f"redirect:{m.split(':', 1)[1]} (not followed offline)" for n in st["nodes"][:1] for m in n["mechanisms"] if m.startswith("redirect:")]
    pos = [x for x in st["ranges"] if x["qualifier"] == "+"]
    prev = "v=spf1 " + " ".join(f"{x['family']}:{x['range']}" for x in pos[:MAX_LIST]) + " " + (("~" if _all_q(parse_record(recs[0])) is None else _all_q(parse_record(recs[0])).replace("+", "")) + "all")
    return {"mode": "resolved" if resolve else "offline", "ip4": [{k: x[k] for k in ("range", "qualifier", "via")} for x in r4[:MAX_LIST]], "ip6": [{k: x[k] for k in ("range", "qualifier", "via")} for x in r6[:MAX_LIST]],
            "ip4_total": len(r4), "ip6_total": len(r6), "more_not_shown": max(0, len(r4) - MAX_LIST) + max(0, len(r6) - MAX_LIST),
            "not_flattened": unresolved[:MAX_LIST], "preview_record": prev[:1000], "preview_length": len(prev), "issues": [i for i in st["issues"] if i["level"] != "info"][:MAX_LIST],
            "warning": "Flattening is fragile: providers change their IP ranges without telling you, so a flattened record silently goes stale and mail starts failing SPF. Only use it with automatic re-flattening, and keep the record under 450 characters. This is a preview, not a ready-to-publish record: a/mx/exists/ptr mechanisms are not resolved and 'exp' is dropped."}


@s.tool("flatten_preview", "Preview the ip4/ip6 ranges reachable from an SPF record (capped at 50 each), following includes only if resolve=true. Lists mechanisms it could not flatten. Flattening is fragile; this is a preview only.",
        {"record": {"type": "string"}, "domain": {"type": "string"}, "resolve": {"type": "boolean"},
         "resolver": {"type": "string", "enum": list(_dns.PUBLIC_RESOLVERS) + ["system"]}}, ["record"])
def flatten_preview(record, domain=None, resolve=False, resolver="1.1.1.1"):
    return flatten_impl(record, domain, resolve, resolver)


if __name__ == "__main__":
    s.run()
