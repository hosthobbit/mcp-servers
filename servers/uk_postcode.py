#!/usr/bin/env python3
"""MCP server: UK postcode lookup via postcodes.io plus offline postcode formatting and format checks."""
import json, os, re, sys, urllib.parse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _http

# Online tools use https://api.postcodes.io (free, no key; data from ONS/OS open data, date checked 2026-12-15).
# Limits: the format check says a postcode LOOKS valid, not that it exists or is in use; validate/lookup ask postcodes.io,
# whose dataset can lag new or terminated postcodes. Only postcodes and coordinates are sent. Channel Islands, Isle of Man
# and BFPO postcodes are not covered by the format regex apart from standard forms.
API = "https://api.postcodes.io"
# Standard UK postcode pattern (outward + inward), no spaces, upper case.
PC_RE = re.compile(r"^(GIR0AA|(?:[A-PR-UWYZ](?:\d{1,2}|[A-HK-Y]\d{1,2}|\d[A-HJKPSTUW]|[A-HK-Y]\d[ABEHMNPRV-Y]))\d[ABD-HJLNP-UW-Z]{2})$")
KEEP = ("postcode", "quality", "country", "region", "admin_district", "admin_county", "admin_ward", "parish", "parliamentary_constituency",
        "outcode", "incode", "longitude", "latitude", "lsoa", "msoa", "nhs_ha", "european_electoral_region")
NOTE = "Open data may lag; check the official source (Royal Mail PAF / ONS) where it matters."

s = Server("uk-postcode", "0.1.0")


def normalise(pc):
    if not isinstance(pc, str):
        raise ValueError("postcode must be a string")
    c = re.sub(r"[\s\-\.]", "", pc).upper()
    if not 5 <= len(c) <= 7 or not c.isalnum():
        raise ValueError(f"not a plausible postcode: {pc!r}")
    return c


def split(pc):
    c = normalise(pc)
    out, inw = c[:-3], c[-3:]
    area = re.match(r"[A-Z]+", out)
    return {"outward": out, "inward": inw, "area": area.group(0) if area else "", "district": out,
            "sector": out + " " + inw[0], "unit": out + " " + inw}


def describe(pc):
    c = normalise(pc)
    sp = split(c)
    return {"input": pc, "normalised": c, "formatted": f"{sp['outward']} {sp['inward']}", **sp, "format_valid": bool(PC_RE.match(c)),
            "note": "format_valid only means the shape is legal, not that the postcode exists."}


def slim(r):
    return {k: r[k] for k in KEEP if k in r} if isinstance(r, dict) else r


def parse_response(body):
    """postcodes.io wraps data as {status, result}. Return the result (may be None)."""
    if not isinstance(body, dict) or "result" not in body:
        raise ValueError("unexpected response shape from postcodes.io")
    return body["result"]


def fetch(path):
    status, _, raw = _http.get(API + path)
    try:
        body = json.loads(raw.decode("utf-8"))
    except Exception:
        raise ValueError(f"postcodes.io returned HTTP {status} with a non-JSON body")
    if status == 404:
        return None
    if status != 200:
        raise ValueError(f"postcodes.io HTTP {status}: {str(body.get('error', ''))[:120]}")
    return parse_response(body)


def pcoord(v, name, lo, hi):
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not lo <= v <= hi:
        raise ValueError(f"{name} must be a number between {lo} and {hi}")
    return float(v)


def pint(v, name, lo, hi, default):
    if v is None:
        return default
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        raise ValueError(f"{name} must be a whole number from {lo} to {hi}")
    return v


@s.tool("lookup", "Look up a postcode (location, council, ward, constituency) via postcodes.io.", {"postcode": {"type": "string"}}, ["postcode"])
def lookup(postcode):
    c = normalise(postcode)
    r = fetch("/postcodes/" + urllib.parse.quote(c))
    return {"found": False, "postcode": c, "note": NOTE} if r is None else {"found": True, **slim(r), "source": API, "note": NOTE}


@s.tool("validate", "Ask postcodes.io whether a postcode exists (also reports offline format validity).", {"postcode": {"type": "string"}}, ["postcode"])
def validate(postcode):
    c = normalise(postcode)
    r = fetch("/postcodes/" + urllib.parse.quote(c) + "/validate")
    return {"postcode": c, "format_valid": bool(PC_RE.match(c)), "exists_in_postcodes_io": bool(r), "note": NOTE}


@s.tool("reverse_geocode", "Postcodes near a latitude/longitude (UK only).",
        {"latitude": {"type": "number"}, "longitude": {"type": "number"}, "limit": {"type": "integer", "description": "1-20, default 5"}, "radius_m": {"type": "integer", "description": "1-2000, default 100"}},
        ["latitude", "longitude"])
def reverse_geocode(latitude, longitude, limit=5, radius_m=100):
    la, lo = pcoord(latitude, "latitude", -90, 90), pcoord(longitude, "longitude", -180, 180)
    q = urllib.parse.urlencode({"lat": la, "lon": lo, "limit": pint(limit, "limit", 1, 20, 5), "radius": pint(radius_m, "radius_m", 1, 2000, 100)})
    r = fetch("/postcodes?" + q) or []
    return {"count": len(r), "results": [slim(x) for x in r[:20]], "note": NOTE}


@s.tool("nearest", "Postcodes nearest to a given postcode.", {"postcode": {"type": "string"}, "limit": {"type": "integer", "description": "1-20, default 5"}, "radius_m": {"type": "integer", "description": "1-2000, default 200"}}, ["postcode"])
def nearest(postcode, limit=5, radius_m=200):
    c = normalise(postcode)
    q = urllib.parse.urlencode({"limit": pint(limit, "limit", 1, 20, 5), "radius": pint(radius_m, "radius_m", 1, 2000, 200)})
    r = fetch("/postcodes/" + urllib.parse.quote(c) + "/nearest?" + q)
    return {"found": False, "postcode": c} if r is None else {"postcode": c, "count": len(r), "results": [slim(x) for x in r[:20]], "note": NOTE}


@s.tool("normalise", "OFFLINE: tidy a postcode (case, spacing), split outward/inward, and check the format. No network.", {"postcode": {"type": "string"}}, ["postcode"])
def normalise_tool(postcode):
    return describe(postcode)


@s.tool("split", "OFFLINE: split a postcode into outward/inward, area, district, sector and unit.", {"postcode": {"type": "string"}}, ["postcode"])
def split_tool(postcode):
    return split(postcode)


if __name__ == "__main__":
    s.run()
