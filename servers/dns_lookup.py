#!/usr/bin/env python3
"""MCP server: DNS lookups through a raw DNS client (A AAAA MX TXT NS CNAME SOA CAA PTR), resolver comparison and reverse lookups.

Limits: queries go straight to 1.1.1.1, 8.8.8.8, 9.9.9.9 or the resolvers in /etc/resolv.conf ('system') over UDP, with TCP
if truncated. No DNSSEC validation, no DoH/DoT, no recursion of its own (it asks a resolver). Answers are capped at 50 records.
Diagnostics only: for checking your own domains. Results from a resolver can be cached, so TTLs are what that resolver has left.
"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from concurrent.futures import ThreadPoolExecutor
from mcpkit import Server
import _dns

s = Server("dns-lookup", "0.1.0")
TYPES = ["A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA", "CAA", "PTR"]
RESOLVERS = list(_dns.PUBLIC_RESOLVERS) + ["system"]
CAP = 50


def _check_type(t):
    t = (t or "A").upper()
    if t not in TYPES:
        raise ValueError(f"type must be one of {', '.join(TYPES)}")
    return t


def summarise(res, qtype):
    ans = [{"name": a["name"], "type": a["type"], "ttl": a["ttl"], "data": a["data"]} for a in res["answers"]]
    out = {"resolver": res.get("resolver"), "rcode": res["rcode"], "ms": res.get("ms"), "transport": res.get("transport"),
           "answers": ans[:CAP], "count": len(ans)}
    if len(ans) > CAP:
        out["note"] = f"showing first {CAP} of {len(ans)} records"
    if res["rcode"] == "NOERROR" and not any(a["type"] == qtype for a in ans):
        out["note"] = "NOERROR but no records of this type (NODATA)" + (" - only a CNAME chain was returned" if ans else "")
    if res["rcode"] == "NXDOMAIN":
        out["note"] = "the name does not exist"
        soa = [a["data"] for a in res["authority"] if a["type"] == "SOA"]
        if soa:
            out["authority_soa"] = soa[0]
    return out


def compare(results):
    """results: {resolver: summary-or-error}. Compare answer sets of the successful ones, ignoring TTL and order."""
    sets = {}
    for r, v in results.items():
        if "error" not in v:
            sets[r] = sorted({(a["type"], a["data"].lower()) for a in v["answers"]})
    if not sets:
        return {"agree": None, "differences": [], "summary": "no resolver answered"}
    first = next(iter(sets.values()))
    allv = {x for v in sets.values() for x in v}
    common = set.intersection(*[set(v) for v in sets.values()])
    diffs = [{"record": f"{t} {d}", "missing_from": [r for r, v in sets.items() if (t, d) not in v]} for t, d in sorted(allv - common)]
    agree = all(v == first for v in sets.values())
    rc = {v["rcode"] for v in results.values() if "error" not in v}
    summary = "all resolvers agree" if agree and len(rc) == 1 else "resolvers differ"
    if agree and len(rc) > 1:
        summary = "same records but different response codes: " + ", ".join(sorted(rc))
    if len(sets) < len(results):
        summary += f" (only {len(sets)} of {len(results)} resolvers answered)"
    return {"agree": agree and len(rc) == 1, "differences": diffs[:CAP], "summary": summary,
            "note": "Differences are normal during propagation, with geo/load-balanced DNS (round-robin A records) or stale caches."}


def _one(name, qtype, resolver):
    try:
        return summarise(_dns.resolve(name, qtype, resolver, timeout=3.0), qtype)
    except _dns.DNSError as e:
        return {"resolver": resolver, "error": str(e)}


@s.tool("lookup", "Look up one DNS record type for a name through a chosen resolver (1.1.1.1, 8.8.8.8, 9.9.9.9 or 'system'). Not DNSSEC-validated.",
        {"name": {"type": "string", "description": "domain name, e.g. example.com"},
         "type": {"type": "string", "enum": TYPES, "description": "record type, default A"},
         "resolver": {"type": "string", "enum": RESOLVERS, "description": "default 1.1.1.1"}}, ["name"])
def lookup(name, type="A", resolver="1.1.1.1"):
    t, n = _check_type(type), _dns.normalise_name(name)
    if not n:
        raise ValueError("a domain name is required")
    if resolver not in RESOLVERS:
        raise ValueError(f"resolver must be one of {', '.join(RESOLVERS)}")
    try:
        return {"name": n, "type": t, **summarise(_dns.resolve(n, t, resolver), t)}
    except _dns.DNSError as e:
        raise ValueError(str(e))


@s.tool("compare_resolvers", "Ask 1.1.1.1, 8.8.8.8 and 9.9.9.9 the same question and report whether they agree (useful for checking DNS propagation).",
        {"name": {"type": "string"}, "type": {"type": "string", "enum": TYPES}}, ["name"])
def compare_resolvers(name, type="A"):
    t, n = _check_type(type), _dns.normalise_name(name)
    if not n:
        raise ValueError("a domain name is required")
    with ThreadPoolExecutor(3) as ex:
        futs = {r: ex.submit(_one, n, t, r) for r in _dns.PUBLIC_RESOLVERS}
        results = {r: f.result() for r, f in futs.items()}
    return {"name": n, "type": t, "results": results, **compare(results)}


@s.tool("reverse_lookup", "Reverse DNS (PTR) lookup for a public IPv4/IPv6 address. Private, loopback and reserved addresses are refused unless MCP_ALLOW_PRIVATE=1.",
        {"ip": {"type": "string"}, "resolver": {"type": "string", "enum": RESOLVERS}}, ["ip"])
def reverse_lookup(ip, resolver="1.1.1.1"):
    try:
        ptr = _dns.reverse_name(ip.strip())
    except ValueError:
        raise ValueError(f"not a valid IP address: {ip!r}")
    if not _dns.is_public_ip(ip.strip()) and not _dns.allow_private():
        raise ValueError("non-public address refused; set MCP_ALLOW_PRIVATE=1 to allow")
    if resolver not in RESOLVERS:
        raise ValueError(f"resolver must be one of {', '.join(RESOLVERS)}")
    try:
        res = summarise(_dns.resolve(ptr, "PTR", resolver), "PTR")
    except _dns.DNSError as e:
        raise ValueError(str(e))
    return {"ip": ip.strip(), "ptr_name": ptr, "hostnames": [a["data"] for a in res["answers"] if a["type"] == "PTR"], **res,
            "note": "A PTR record is set by the IP's owner and is not proof of identity; confirm with a forward lookup."}


if __name__ == "__main__":
    s.run()
