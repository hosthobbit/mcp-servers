#!/usr/bin/env python3
"""MCP server: check a domain's email authentication DNS records (SPF, DMARC, DKIM, MX, MTA-STS) and parse pasted records.

Limits: DNS only, through a public resolver (1.1.1.1 by default). DKIM selectors cannot be listed from DNS, so only the
selectors you give (or a short list of common ones) are probed: "not found" does not prove DKIM is absent. The SPF lookup count
follows include/redirect up to 10 levels and 25 DNS queries and does not evaluate ip ranges or macros. MTA-STS is checked as the
DNS record only (the policy file is not fetched). This inspects records; it never sends mail. For domains you own.
"""
import base64, ipaddress, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from concurrent.futures import ThreadPoolExecutor
from mcpkit import Server
import _dns

s = Server("email-auth-check", "0.1.0")
SPF_LOOKUP_LIMIT = 10  # RFC 7208 section 4.6.4 (https://www.rfc-editor.org/rfc/rfc7208#section-4.6.4)
QUERY_BUDGET = 25
COMMON_SELECTORS = ["default", "google", "selector1", "selector2", "k1", "k2", "s1", "s2", "mail", "dkim", "smtp", "mandrill", "mxvault"]
MAX_SELECTORS = 20
SEL_RE = re.compile(r"^[a-z0-9]([a-z0-9._-]{0,61}[a-z0-9])?$")


def _i(level, msg):
    return {"level": level, "message": msg}


# ---------------------------------------------------------------- SPF
def parse_spf(record):
    if not isinstance(record, str) or not record.strip():
        raise ValueError("record text is required")
    rec = record.strip().strip('"')
    toks = rec.split()
    issues, terms, mods = [], [], {}
    if not toks or toks[0].lower() != "v=spf1":
        return {"valid": False, "issues": [_i("error", "record must start with v=spf1")], "terms": [], "modifiers": {}, "all": None, "static_lookups": 0}
    if len(rec) > 450:
        issues.append(_i("warn", f"record is {len(rec)} characters; keep under ~450 so the DNS reply fits one UDP packet (strings over 255 must be split)"))
    all_seen = False
    for t in toks[1:]:
        if re.match(r"^[A-Za-z][A-Za-z0-9_.\-]*=", t):
            k, v = t.split("=", 1)
            k = k.lower()
            if k in mods and k in ("redirect", "exp"):
                issues.append(_i("error", f"modifier {k} appears more than once (permerror)"))
            mods[k] = v
            continue
        m = re.match(r"^([+\-~?]?)([A-Za-z0-9]+)(.*)$", t)
        if not m or m.group(2).lower() not in ("all", "include", "a", "mx", "ptr", "ip4", "ip6", "exists"):
            issues.append(_i("error", f"unknown or malformed term {t[:60]!r} (permerror)"))
            continue
        q, mech, rest = m.group(1) or "+", m.group(2).lower(), m.group(3)
        value = rest[1:] if rest.startswith(":") else rest
        if all_seen:
            issues.append(_i("warn", f"term {t[:40]!r} comes after 'all' and is ignored"))
        if mech in ("ip4", "ip6"):
            try:
                (ipaddress.IPv6Network if mech == "ip6" else ipaddress.IPv4Network)(value, strict=False)
            except ValueError:
                issues.append(_i("error", f"invalid {mech} value {value[:50]!r}"))
        if mech in ("include", "exists") and not value:
            issues.append(_i("error", f"{mech} needs a domain"))
        if mech == "ptr":
            issues.append(_i("warn", "ptr is deprecated (RFC 7208) and slow; remove it"))
        if mech == "all":
            all_seen = True
        terms.append({"qualifier": q, "mechanism": mech, "value": value or None})
    allq = next((x["qualifier"] for x in terms if x["mechanism"] == "all"), None)
    if allq == "+":
        issues.append(_i("error", "+all lets anyone send as this domain; use -all (or ~all while testing)"))
    elif allq == "?":
        issues.append(_i("warn", "?all (neutral) gives no protection; use ~all or -all"))
    elif allq == "~":
        issues.append(_i("info", "~all (softfail) is common and fine with DMARC enforcement; -all is stricter"))
    elif allq is None and "redirect" not in mods:
        issues.append(_i("warn", "no 'all' mechanism or redirect: unmatched mail gets a neutral result; end with -all or ~all"))
    if allq and "redirect" in mods:
        issues.append(_i("info", "redirect is ignored because the record has an 'all' mechanism"))
    static = sum(1 for x in terms if x["mechanism"] in ("include", "a", "mx", "ptr", "exists")) + (1 if "redirect" in mods and not allq else 0)
    if static > SPF_LOOKUP_LIMIT:
        issues.append(_i("error", f"{static} DNS-lookup terms in this record alone; the limit is {SPF_LOOKUP_LIMIT}"))
    return {"valid": not any(x["level"] == "error" and "must start" in x["message"] for x in issues), "terms": terms, "modifiers": mods, "all": allq,
            "static_lookups": static, "issues": issues}


def _spf_records(txts):
    return [t for t in txts if re.match(r"^\s*v=spf1(\s|$)", t, re.I)]


def spf_tree(domain, fetch):
    """Resolve include/redirect recursively with fetch(domain)->list of TXT strings. Returns counts and issues. Offline-testable."""
    st = {"lookups": 0, "queries": 0, "void": 0, "issues": [], "includes": [], "truncated": False}
    seen = set()

    def walk(d, depth):
        if d in seen:
            st["issues"].append(_i("error", f"SPF loop through {d}"))
            return
        seen.add(d)
        if depth > 10 or st["queries"] >= QUERY_BUDGET:
            st["truncated"] = True
            return
        st["queries"] += 1
        try:
            txts = fetch(d)
        except _dns.DNSError as e:
            st["issues"].append(_i("warn", f"could not fetch SPF for {d}: {e}"))
            return
        recs = _spf_records(txts or [])
        if not recs:
            st["void"] += 1
            if depth:
                st["issues"].append(_i("error", f"include/redirect target {d} has no SPF record (permerror)"))
            return
        if len(recs) > 1:
            st["issues"].append(_i("error", f"{d} publishes {len(recs)} SPF records; only one is allowed (permerror)"))
        p = parse_spf(recs[0])
        if depth:
            st["includes"].append(d)
            st["issues"] += [dict(i, message=f"[{d}] " + i["message"]) for i in p["issues"] if i["level"] == "error"]
        for t in p["terms"]:
            if t["mechanism"] in ("a", "mx", "ptr", "exists"):
                st["lookups"] += 1
            elif t["mechanism"] == "include" and t["value"]:
                st["lookups"] += 1
                walk(t["value"].lower().rstrip("."), depth + 1)
        if "redirect" in p["modifiers"] and not p["all"]:
            st["lookups"] += 1
            walk(p["modifiers"]["redirect"].lower().rstrip("."), depth + 1)

    walk(domain, 0)
    if st["lookups"] > SPF_LOOKUP_LIMIT:
        st["issues"].append(_i("error", f"{st['lookups']} DNS lookups needed; the limit is {SPF_LOOKUP_LIMIT} (receivers return permerror and SPF fails)"))
    elif st["lookups"] >= 8:
        st["issues"].append(_i("warn", f"{st['lookups']} of {SPF_LOOKUP_LIMIT} DNS lookups used; little room left"))
    if st["void"] > 2:
        st["issues"].append(_i("warn", f"{st['void']} void lookups (limit 2 in RFC 7208)"))
    if st["truncated"]:
        st["issues"].append(_i("warn", "stopped following includes (depth or query budget); count may be low"))
    return st


# ---------------------------------------------------------------- DMARC
def parse_dmarc(record):
    if not isinstance(record, str) or not record.strip():
        raise ValueError("record text is required")
    parts = [p.strip() for p in record.strip().strip('"').split(";") if p.strip()]
    tags = {}
    for p in parts:
        k, _, v = p.partition("=")
        tags.setdefault(k.strip().lower(), v.strip())
    issues = []
    if not parts or parts[0].replace(" ", "").lower() != "v=dmarc1":
        return {"valid": False, "tags": tags, "issues": [_i("error", "record must start with v=DMARC1")]}
    pol = tags.get("p", "").lower()
    if pol not in ("none", "quarantine", "reject"):
        issues.append(_i("error", f"p= must be none, quarantine or reject (got {pol!r})"))
    elif pol == "none":
        issues.append(_i("warn", "p=none only monitors; move to quarantine/reject once reports look clean"))
    sp = tags.get("sp", "").lower()
    if sp and sp not in ("none", "quarantine", "reject"):
        issues.append(_i("error", f"sp= invalid value {sp!r}"))
    elif sp == "none" and pol in ("quarantine", "reject"):
        issues.append(_i("warn", "sp=none leaves subdomains unprotected"))
    pct = 100
    if "pct" in tags:
        if tags["pct"].isdigit() and 0 <= int(tags["pct"]) <= 100:
            pct = int(tags["pct"])
            if pct < 100 and pol != "none":
                issues.append(_i("warn", f"pct={pct}: policy applies to only {pct}% of failing mail"))
        else:
            issues.append(_i("error", f"pct must be 0-100 (got {tags['pct'][:10]!r})"))
    rua, ruf = [], []
    for key, lst in (("rua", rua), ("ruf", ruf)):
        for u in filter(None, (x.strip() for x in tags.get(key, "").split(","))):
            lst.append(u)
            if not u.lower().startswith("mailto:") and not u.lower().startswith("https:"):
                issues.append(_i("error", f"{key} URI {u[:60]!r} should start with mailto:"))
    if not rua:
        issues.append(_i("warn", "no rua= address: you will not receive aggregate reports"))
    for k in ("adkim", "aspf"):
        if k in tags and tags[k].lower() not in ("r", "s"):
            issues.append(_i("error", f"{k} must be r or s"))
    unknown = [k for k in tags if k not in ("v", "p", "sp", "pct", "rua", "ruf", "adkim", "aspf", "fo", "rf", "ri")]
    if unknown:
        issues.append(_i("info", "unrecognised tags: " + ", ".join(unknown[:5])))
    if len(parts) > 1 and not parts[1].lower().startswith("p="):
        issues.append(_i("warn", "p= should be the second tag (some receivers are strict about order)"))
    return {"valid": not any(i["level"] == "error" for i in issues), "policy": pol or None, "subdomain_policy": sp or None, "pct": pct,
            "rua": rua, "ruf": ruf, "adkim": tags.get("adkim", "r"), "aspf": tags.get("aspf", "r"), "tags": tags, "issues": issues}


# ---------------------------------------------------------------- DKIM
def _der(b, off):
    tag = b[off]; ln = b[off + 1]; p = off + 2
    if ln & 0x80:
        n = ln & 0x7F; ln = int.from_bytes(b[p: p + n], "big"); p += n
    return tag, p, p + ln


def rsa_bits(p_b64):
    """Estimate RSA modulus size from a base64 SubjectPublicKeyInfo; None if it isn't RSA/parsable."""
    try:
        der = base64.b64decode(re.sub(r"\s", "", p_b64) + "==", validate=False)
        _, a, _ = _der(der, 0)
        _, _, e = _der(der, a)           # algorithm identifier
        t, bs, be = _der(der, e)         # BIT STRING
        if t != 0x03:
            return None
        _, a2, _ = _der(der, bs + 1)     # RSAPublicKey sequence
        t, ns, ne = _der(der, a2)
        n = der[ns:ne].lstrip(b"\x00")
        return len(n) * 8 if t == 0x02 and n else None
    except Exception:
        return None


def parse_dkim(record):
    if not isinstance(record, str) or not record.strip():
        raise ValueError("record text is required")
    tags = {}
    for p in record.strip().strip('"').split(";"):
        k, _, v = p.partition("=")
        if k.strip():
            tags.setdefault(k.strip().lower(), v.strip())
    issues = []
    if tags.get("v", "DKIM1").upper() != "DKIM1":
        issues.append(_i("error", "v= must be DKIM1"))
    key = re.sub(r"\s", "", tags.get("p", ""))
    revoked = "p" in tags and not key
    bits = None
    if "p" not in tags:
        issues.append(_i("error", "no p= public key"))
    elif revoked:
        issues.append(_i("warn", "p= is empty: this key has been revoked"))
    elif tags.get("k", "rsa").lower() == "rsa":
        bits = rsa_bits(key)
        if bits is None:
            issues.append(_i("warn", "could not read the RSA key (truncated or split record?)"))
        elif bits < 1024:
            issues.append(_i("error", f"RSA key is only {bits} bits"))
        elif bits < 2048:
            issues.append(_i("warn", f"RSA key is {bits} bits; 2048 is recommended"))
    if "y" in tags.get("t", "").lower().split(":"):
        issues.append(_i("warn", "t=y marks this key as testing mode"))
    return {"valid": not any(i["level"] == "error" for i in issues), "key_type": tags.get("k", "rsa"), "key_bits": bits, "revoked": revoked, "testing": "y" in tags.get("t", "").split(":"), "issues": issues}


# ---------------------------------------------------------------- live checks
def _txt(name, resolver):
    return _dns.txt_records(name, resolver)[0]


def check_mx(domain, resolver):
    try:
        r = _dns.resolve(domain, "MX", resolver)
    except _dns.DNSError as e:
        return {"error": str(e), "issues": [_i("warn", "MX lookup failed")]}
    mx = sorted(((a["fields"]["preference"], a["fields"]["exchange"]) for a in r["answers"] if a["type"] == "MX"))
    issues = []
    if not mx:
        issues.append(_i("warn", "no MX records: mail falls back to the A record, which is rarely intended"))
    elif len(mx) == 1 and mx[0][1] in ("", "."):
        issues.append(_i("info", "null MX: this domain says it does not accept mail"))
    elif len(mx) == 1:
        issues.append(_i("info", "single MX host: no backup"))
    return {"records": [{"preference": p, "host": h} for p, h in mx][:20], "issues": issues}


def check_dmarc(domain, resolver):
    labels, tried = domain.split("."), []
    for i in range(0, max(1, len(labels) - 1)):
        d = ".".join(labels[i:])
        tried.append(d)
        try:
            recs = [t for t in _txt("_dmarc." + d, resolver) if re.match(r"^\s*v=DMARC1", t, re.I)]
        except _dns.DNSError as e:
            return {"found": False, "issues": [_i("warn", f"DMARC lookup failed: {e}")]}
        if recs:
            out = parse_dmarc(recs[0])
            out.update(found=True, record=recs[0][:500], inherited_from=None if d == domain else d)
            if len(recs) > 1:
                out["issues"].append(_i("error", "multiple DMARC records: receivers ignore DMARC"))
            return out
    return {"found": False, "checked": ["_dmarc." + d for d in tried], "issues": [_i("error", "no DMARC record found")]}


def check_dkim(domain, selectors, resolver):
    def one(sel):
        name = f"{sel}._domainkey.{domain}"
        try:
            recs = [t for t in _txt(name, resolver) if "p=" in t.replace(" ", "") or t.lower().startswith("v=dkim1")]
        except _dns.DNSError as e:
            return {"selector": sel, "error": str(e)}
        if not recs:
            return {"selector": sel, "found": False}
        return {"selector": sel, "found": True, **{k: v for k, v in parse_dkim(recs[0]).items()}}
    with ThreadPoolExecutor(5) as ex:
        res = list(ex.map(one, selectors))
    found = [r for r in res if r.get("found")]
    issues = [] if found else [_i("warn", f"no DKIM key found for the {len(selectors)} selector(s) tried; your provider's selector may be different")]
    return {"selectors_tried": selectors, "found": found, "not_found": [r["selector"] for r in res if r.get("found") is False],
            "errors": [r for r in res if "error" in r], "issues": issues}


def check_mta_sts(domain, resolver):
    out = {}
    for key, name, pre in (("mta_sts", "_mta-sts." + domain, "v=STSv1"), ("tls_rpt", "_smtp._tls." + domain, "v=TLSRPTv1")):
        try:
            recs = [t for t in _txt(name, resolver) if t.strip().lower().startswith(pre.lower())]
        except _dns.DNSError as e:
            out[key] = {"error": str(e)}; continue
        out[key] = {"found": bool(recs), "record": recs[0][:200] if recs else None}
    out["issues"] = [] if out.get("mta_sts", {}).get("found") else [_i("info", "no MTA-STS record (optional; protects inbound mail from TLS downgrade). The policy file is not checked here.")]
    return out


def check_domain_impl(domain, selectors=None, resolver="1.1.1.1"):
    d = _dns.normalise_name(domain)
    if not d or "." not in d:
        raise ValueError("give a full domain such as example.com")
    is_ip = True
    try:
        ipaddress.ip_address(d)
    except ValueError:
        is_ip = False
    if is_ip:
        raise ValueError("give a domain name, not an IP address")
    if resolver not in _dns.PUBLIC_RESOLVERS and resolver != "system":
        raise ValueError("resolver must be 1.1.1.1, 8.8.8.8, 9.9.9.9 or system")
    sels = [x.strip().lower() for x in (selectors or COMMON_SELECTORS)]
    if len(sels) > MAX_SELECTORS:
        raise ValueError(f"at most {MAX_SELECTORS} selectors")
    for x in sels:
        if not SEL_RE.match(x):
            raise ValueError(f"invalid DKIM selector {x[:30]!r}")
    try:
        spf_txts = _txt(d, resolver)
    except _dns.DNSError as e:
        raise ValueError(f"DNS lookup failed: {e}")
    recs = _spf_records(spf_txts)
    if not recs:
        spf = {"found": False, "issues": [_i("error", "no SPF record")]}
    else:
        spf = {"found": True, "record": recs[0][:600], **parse_spf(recs[0])}
        if len(recs) > 1:
            spf["issues"].append(_i("error", f"{len(recs)} SPF records published; only one is allowed (permerror)"))
        tree = spf_tree(d, lambda x: _txt(x, resolver))
        spf.update(dns_lookups=tree["lookups"], lookup_limit=SPF_LOOKUP_LIMIT, includes_followed=tree["includes"][:30], issues=spf["issues"] + tree["issues"])
    out = {"domain": d, "resolver": resolver, "spf": spf, "dmarc": check_dmarc(d, resolver), "dkim": check_dkim(d, sels, resolver),
           "mx": check_mx(d, resolver), "mta_sts": check_mta_sts(d, resolver)}
    flat = [(sec, i) for sec, v in out.items() if isinstance(v, dict) for i in v.get("issues", [])]
    out["summary"] = {"errors": [f"{sec}: {i['message']}" for sec, i in flat if i["level"] == "error"][:20],
                      "warnings": [f"{sec}: {i['message']}" for sec, i in flat if i["level"] == "warn"][:20]}
    out["note"] = "DNS-only check. DKIM 'not found' only covers the selectors tried."
    return out


@s.tool("check_domain", "Check SPF (parse, true DNS-lookup count vs limit 10, +all/?all/~all, multiple records), DMARC (policy, pct, rua/ruf), DKIM (probe selectors), MX and MTA-STS for a domain via public DNS.",
        {"domain": {"type": "string", "description": "e.g. example.com"},
         "selectors": {"type": "array", "items": {"type": "string"}, "description": f"DKIM selectors to probe (max {MAX_SELECTORS}); default is a short list of common ones"},
         "resolver": {"type": "string", "enum": list(_dns.PUBLIC_RESOLVERS) + ["system"]}}, ["domain"])
def check_domain(domain, selectors=None, resolver="1.1.1.1"):
    return check_domain_impl(domain, selectors, resolver)


@s.tool("parse_spf", "Parse and lint a pasted SPF record (offline, no DNS): terms, qualifier of 'all', static lookup count, problems.",
        {"record": {"type": "string"}}, ["record"])
def parse_spf_tool(record):
    return parse_spf(record)


@s.tool("parse_dmarc", "Parse and lint a pasted DMARC record (offline): policy, pct, rua/ruf, alignment, problems.", {"record": {"type": "string"}}, ["record"])
def parse_dmarc_tool(record):
    return parse_dmarc(record)


@s.tool("parse_dkim", "Parse and lint a pasted DKIM key record (offline): key type, estimated RSA size, revoked or testing flags.", {"record": {"type": "string"}}, ["record"])
def parse_dkim_tool(record):
    return parse_dkim(record)


if __name__ == "__main__":
    s.run()
