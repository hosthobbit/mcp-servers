#!/usr/bin/env python3
"""MCP server: public RDAP lookups for domains, IP addresses and AS numbers (registrar, dates, status, nameservers, network owner).

Limits: uses the free, keyless https://rdap.org bootstrap service, which redirects to the registry's own RDAP server. Not every
TLD publishes RDAP (those return 404), registries rate-limit, and personal registrant data is redacted by most registries so none
is returned here. Dates are as reported by the registry. This is a status check, not legal proof of ownership.
"""
import ipaddress, json, os, re, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from datetime import datetime, timezone
from mcpkit import Server
import _http
import _dns

s = Server("rdap-domain", "0.1.0")
BASE = "https://rdap.org"  # public RDAP bootstrap, no key: https://about.rdap.org/
WARN_DAYS = 30
RISKY_STATUS = {"clienthold", "serverhold", "pendingdelete", "redemptionperiod", "inactive"}


def _dt(v):
    try:
        return datetime.fromisoformat(v.replace("Z", "+00:00")) if v else None
    except ValueError:
        return None


def _fn(entity):
    vc = (entity.get("vcardArray") or [None, []])[1]
    for item in vc:
        if item and item[0] == "fn":
            return item[3]
    return None


def _walk(entities, role, out=None):
    out = [] if out is None else out
    for e in entities or []:
        if role in (e.get("roles") or []):
            out.append(e)
        _walk(e.get("entities"), role, out)
    return out


def parse_domain(j, now=None):
    now = now or datetime.now(timezone.utc)
    ev = {e.get("eventAction"): e.get("eventDate") for e in j.get("events", []) if isinstance(e, dict)}
    exp = _dt(ev.get("expiration"))
    status = [x for x in j.get("status", [])]
    reg = _walk(j.get("entities"), "registrar")
    ns = sorted({n.get("ldhName", "").lower().rstrip(".") for n in j.get("nameservers", []) if n.get("ldhName")})
    iana = next((p.get("identifier") for e in reg for p in e.get("publicIds", []) if "iana" in p.get("type", "").lower()), None)
    out = {"domain": (j.get("ldhName") or "").lower(), "registrar": _fn(reg[0]) if reg else None, "registrar_iana_id": iana,
           "registered": ev.get("registration"), "expires": ev.get("expiration"), "last_changed": ev.get("last changed"),
           "last_rdap_update": ev.get("last update of RDAP database"), "status": status[:20], "nameservers": ns[:20],
           "dnssec_signed": (j.get("secureDNS") or {}).get("delegationSigned"), "days_to_expiry": None, "warnings": []}
    if exp:
        out["days_to_expiry"] = int((exp - now).total_seconds() // 86400)
        if out["days_to_expiry"] < 0:
            out["warnings"].append(f"expired {-out['days_to_expiry']} day(s) ago")
        elif out["days_to_expiry"] < WARN_DAYS:
            out["warnings"].append(f"expires in {out['days_to_expiry']} day(s)")
    else:
        out["warnings"].append("registry did not report an expiry date")
    for st in status:
        if re.sub(r"[\s_-]", "", st).lower() in RISKY_STATUS:
            out["warnings"].append(f"status {st!r} usually means the domain is not resolving or is being deleted")
    if not ns:
        out["warnings"].append("no nameservers listed")
    return out


def parse_ip(j):
    cidrs = [f"{c.get('v4prefix') or c.get('v6prefix')}/{c.get('length')}" for c in j.get("cidr0_cidrs", [])]
    abuse = []
    for e in _walk(j.get("entities"), "abuse"):
        for item in (e.get("vcardArray") or [None, []])[1]:
            if item and item[0] == "email":
                abuse.append(item[3])
    owner = next((_fn(e) for e in j.get("entities", []) if _fn(e)), None)
    ev = {e.get("eventAction"): e.get("eventDate") for e in j.get("events", []) if isinstance(e, dict)}
    return {"name": j.get("name"), "handle": j.get("handle"), "range": f"{j.get('startAddress')} - {j.get('endAddress')}", "cidrs": cidrs[:10],
            "ip_version": j.get("ipVersion"), "type": j.get("type"), "country": j.get("country"), "owner": owner, "abuse_contacts": sorted(set(abuse))[:3],
            "registered": ev.get("registration"), "last_changed": ev.get("last changed"), "parent": j.get("parentHandle"), "status": j.get("status", [])[:10]}


def parse_asn(j):
    ev = {e.get("eventAction"): e.get("eventDate") for e in j.get("events", []) if isinstance(e, dict)}
    owner = next((_fn(e) for e in j.get("entities", []) if _fn(e)), None)
    return {"name": j.get("name"), "handle": j.get("handle"), "range": f"AS{j.get('startAutnum')}" + (f" - AS{j.get('endAutnum')}" if j.get("endAutnum") != j.get("startAutnum") else ""),
            "country": j.get("country"), "type": j.get("type"), "owner": owner, "registered": ev.get("registration"), "last_changed": ev.get("last changed"), "status": j.get("status", [])[:10]}


def _fetch(path):
    st, _, body = _http.get(BASE + path, timeout=15, headers={"Accept": "application/rdap+json"})
    if st == 404:
        raise ValueError("no RDAP record found (the registry may not publish RDAP, or the name/number is not registered)")
    if st == 429:
        raise ValueError("rate limited by rdap.org or the registry; wait and retry")
    if st != 200:
        raise ValueError(f"HTTP {st} from rdap.org")
    try:
        return json.loads(body.decode("utf-8", "replace"))
    except ValueError:
        raise ValueError("rdap.org returned something that is not JSON")


@s.tool("domain", "RDAP lookup of a domain: registrar, registration/expiry dates, days to expiry, status codes, nameservers, DNSSEC flag, warnings (under 30 days, hold/redemption).",
        {"name": {"type": "string", "description": "e.g. example.com"}}, ["name"])
def domain(name):
    try:
        n = _dns.normalise_name(name)
    except _dns.DNSError as e:
        raise ValueError(str(e))
    if "." not in n:
        raise ValueError("give a full domain name such as example.com")
    try:
        ipaddress.ip_address(n)
        raise ValueError("that is an IP address; use ip_lookup")
    except ValueError as e:
        if "ip_lookup" in str(e):
            raise
    return {**parse_domain(_fetch("/domain/" + n)), "source": f"{BASE}/domain/{n}", "note": "Registrant details are not returned. Check the registrar for authoritative expiry."}


@s.tool("ip_lookup", "RDAP lookup of a public IPv4/IPv6 address: network name, range, CIDRs, country, owner, abuse contact. Private/reserved addresses refused unless MCP_ALLOW_PRIVATE=1.",
        {"ip": {"type": "string"}}, ["ip"])
def ip_lookup(ip):
    try:
        a = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        raise ValueError(f"not a valid IP address: {ip!r}")
    if not _dns.is_public_ip(str(a)) and not _dns.allow_private():
        raise ValueError("non-public address refused; set MCP_ALLOW_PRIVATE=1 to allow")
    return {"ip": str(a), **parse_ip(_fetch("/ip/" + str(a)))}


@s.tool("asn", "RDAP lookup of an autonomous system number (e.g. 13335 or AS13335): name, owner, country.", {"asn": {"type": ["string", "integer"]}}, ["asn"])
def asn(asn):
    m = re.fullmatch(r"(?:AS)?(\d{1,10})", str(asn).strip(), re.I)
    if not m or int(m.group(1)) > 4294967295:
        raise ValueError("ASN must be a number up to 4294967295, optionally prefixed AS")
    return {"asn": int(m.group(1)), **parse_asn(_fetch("/autnum/" + m.group(1)))}


if __name__ == "__main__":
    s.run()
