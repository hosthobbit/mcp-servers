#!/usr/bin/env python3
"""MCP server: parse, clean, normalise and sanity-check URLs offline (tracking params, homographs, look-alike domains, red flags)."""
import ipaddress, os, re, sys, unicodedata, urllib.parse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server

# HONEST LIMITS: fully offline string analysis. It never fetches the URL, checks reputation, redirects, shorteners' targets or
# certificates, so "no red flags" does NOT mean safe. No public-suffix list is embedded, so "registrable domain" is a guess
# (last two labels, three for common co.uk-style suffixes). Confusable detection uses a small built-in table (common Cyrillic and
# Greek look-alikes), not the full Unicode confusables data. IDNA uses Python's built-in (IDNA 2003) codec.
s = Server("url-safety-parse", "0.1.0")
MAX_URL = 20000
TRACK_EXACT = {"fbclid", "gclid", "gclsrc", "dclid", "gbraid", "wbraid", "msclkid", "mc_eid", "mc_cid", "yclid", "twclid", "igshid", "_hsenc", "_hsmi",
               "mkt_tok", "vero_id", "spm", "s_cid", "ttclid", "li_fat_id", "_ga", "_gl", "cmpid", "oly_enc_id", "oly_anon_id", "rb_clickid", "ref_src", "ref_url"}
TRACK_PREFIX = ("utm_", "hsa_", "pk_", "mtm_", "matomo_")
SHORTENERS = {"bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "tiny.cc", "lnkd.in", "t.ly", "rb.gy"}
SECOND_LEVEL = {"co", "com", "org", "net", "gov", "ac", "edu", "ltd", "plc", "me", "sch", "nhs"}
DEFAULT_PORTS = {"http": 80, "https": 443, "ftp": 21, "ws": 80, "wss": 443}
BAD_SCHEMES = {"javascript", "data", "vbscript", "file", "blob"}
# small confusable table: non-Latin look-alikes -> Latin
CONF = {**{c: "a" for c in "аɑα"}, **{c: "e" for c in "еε"}, **{c: "o" for c in "оοо0"}, **{c: "p" for c in "рρ"}, **{c: "c" for c in "сϲ"},
        **{c: "x" for c in "хχ"}, **{c: "y" for c in "уγ"}, **{c: "i" for c in "іι"}, **{c: "j" for c in "ј"}, **{c: "s" for c in "ѕ"},
        **{c: "h" for c in "һ"}, **{c: "k" for c in "κк"}, **{c: "m" for c in "м"}, **{c: "t" for c in "тτ"}, **{c: "n" for c in "ո"}, **{c: "l" for c in "ӏ"},
        **{c: "u" for c in "υ"}, **{c: "w" for c in "ԝ"}, **{c: "d" for c in "ԁ"}, **{c: "b" for c in "Ь"}}
CONF["0"] = "o"
LEET = str.maketrans({"1": "l", "3": "e", "5": "s", "4": "a", "7": "t", "$": "s", "@": "a"})
ZERO_WIDTH = re.compile("[​-‏⁠﻿‪-‮­]")


def _clean(url):
    if not isinstance(url, str):
        raise ValueError("url must be a string")
    if len(url) > MAX_URL:
        raise ValueError(f"url too long (limit {MAX_URL} characters)")
    u = url.strip()
    if not u:
        raise ValueError("url is empty")
    return u


def _split(url):
    """Return (SplitResult-like dict, notes). Handles missing scheme and keeps userinfo."""
    u = _clean(url)
    notes = []
    stripped = re.sub(r"[\t\r\n]", "", u)
    if stripped != u:
        notes.append("contained tab/newline characters (browsers silently drop these)")
        u = stripped
    if re.fullmatch(r"[^/?#:@\s]+(?::\d+)?(?:[/?#].*)?", u) and "://" not in u and not u.startswith("//"):
        u = "http://" + u
        notes.append("no scheme given; assumed http for analysis")
    elif u.startswith("//"):
        u = "http:" + u
        notes.append("scheme-relative URL; assumed http")
    try:
        p = urllib.parse.urlsplit(u)
        port = p.port
    except ValueError as e:
        raise ValueError(f"cannot parse URL: {e}")
    userinfo, _, hostport = p.netloc.rpartition("@")
    host = p.hostname or ""
    return {"scheme": p.scheme.lower(), "userinfo": userinfo if "@" in p.netloc else None, "host": host, "port": port, "path": p.path, "query": p.query,
            "fragment": p.fragment, "netloc": p.netloc, "has_netloc": bool(p.netloc)}, notes


def _is_tracking(k):
    k = k.lower()
    return k in TRACK_EXACT or k.startswith(TRACK_PREFIX)


def _pairs(q):
    return [x for x in q.split("&") if x != ""]


def _key(pair):
    return urllib.parse.unquote_plus(pair.split("=", 1)[0])


def _to_ascii(host):
    if not host:
        return host
    h = host.lower().rstrip(".")
    try:
        return h.encode("idna").decode("ascii")
    except UnicodeError:
        return h


def _to_unicode(host):
    try:
        return host.encode("ascii").decode("idna") if "xn--" in host else host
    except UnicodeError:
        return host


_UNRESERVED = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


def _pct(m):
    ch = chr(int(m.group(1), 16))
    return ch if ch in _UNRESERVED else "%" + m.group(1).upper()


def _norm_pct(t):
    return re.sub(r"%([0-9a-fA-F]{2})", _pct, t)


def _dot_segments(path):
    out = []
    for seg in path.split("/"):
        if seg == "..":
            if len(out) > 1: out.pop()
        elif seg != ".":
            out.append(seg)
    res = "/".join(out)
    if path.endswith(("/.", "/..")) and not res.endswith("/"):
        res += "/"
    return res


def normalise(url, strip_tracking_params=False, keep_fragment=True, sort_query=True):
    p, notes = _split(url)
    host = _to_ascii(p["host"])
    if ":" in host:
        host = f"[{host}]"
    port = p["port"]
    if port is not None and DEFAULT_PORTS.get(p["scheme"]) == port:
        port = None
    path = _dot_segments(_norm_pct(p["path"])) or ("/" if p["has_netloc"] else "")
    pairs = _pairs(_norm_pct(p["query"]))
    removed = []
    if strip_tracking_params:
        keep = []
        for x in pairs:
            (removed if _is_tracking(_key(x)) else keep).append(_key(x) if _is_tracking(_key(x)) else x)
        pairs = keep
    if sort_query:
        pairs = sorted(pairs, key=lambda x: (x.split("=", 1)[0], x))
    out = p["scheme"] + ":" + ("//" if p["has_netloc"] else "")
    if p["userinfo"] is not None:
        out += p["userinfo"] + "@"
    out += host + (f":{port}" if port else "") + path
    if pairs:
        out += "?" + "&".join(pairs)
    if keep_fragment and p["fragment"]:
        out += "#" + _norm_pct(p["fragment"])
    return out, removed, notes


def _scripts(label):
    sc = set()
    for ch in label:
        if ch.isalpha():
            try:
                sc.add(unicodedata.name(ch).split()[0])
            except ValueError:
                sc.add("UNKNOWN")
    return sc


def _skeleton(label):
    t = "".join(CONF.get(c, c) for c in label.lower())
    t = unicodedata.normalize("NFKD", t).encode("ascii", "ignore").decode()
    return t.translate(LEET).replace("rn", "m").replace("vv", "w")


def _lev(a, b):
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def registrable(host):
    labels = host.split(".")
    if len(labels) <= 2:
        return host
    if len(labels[-1]) == 2 and labels[-2] in SECOND_LEVEL:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _numeric_host(host):
    """Detect IPv4 written as decimal/hex/octal/short forms. Returns ip string or None."""
    if re.fullmatch(r"\d+", host) and int(host) < 2 ** 32:
        return str(ipaddress.IPv4Address(int(host)))
    parts = host.split(".")
    if 1 <= len(parts) <= 4 and all(re.fullmatch(r"0[xX][0-9a-fA-F]+|0[0-7]*|\d+", x) for x in parts) and any(re.match(r"0[xX0-9]", x) and (x.lower().startswith("0x") or (len(x) > 1 and x.startswith("0"))) for x in parts):
        try:
            nums = [int(x, 16) if x.lower().startswith("0x") else (int(x, 8) if len(x) > 1 and x.startswith("0") else int(x)) for x in parts]
            val = 0
            for n in nums[:-1]:
                val = val * 256 + n
            val = val * (256 ** (5 - len(nums))) + nums[-1] if len(nums) < 4 else val * 256 + nums[-1]
            return str(ipaddress.IPv4Address(val))
        except (ValueError, ipaddress.AddressValueError):
            return None
    return None


def red_flags_for(url, brands=None):
    p, notes = _split(url)
    flags = []
    def add(sev, code, msg): flags.append({"severity": sev, "code": code, "message": msg})
    raw = _clean(url)
    host = p["host"]
    ascii_host = _to_ascii(host)
    uni_host = _to_unicode(ascii_host)
    if p["scheme"] in BAD_SCHEMES or (not p["has_netloc"] and p["scheme"] not in ("mailto", "tel")):
        add("high", "dangerous-scheme", f"Scheme '{p['scheme']}' does not point at a normal web page.")
    elif p["scheme"] == "http":
        add("low", "not-https", "Plain http: traffic is not encrypted.")
    elif p["scheme"] not in ("https", "mailto", "tel"):
        add("medium", "unusual-scheme", f"Unusual scheme '{p['scheme']}'.")
    if ZERO_WIDTH.search(raw):
        add("high", "invisible-characters", "Contains zero-width or bidirectional control characters.")
    if re.search(r"[\t\r\n]", raw):
        add("medium", "embedded-whitespace", "Contains tabs/newlines, which browsers drop (used to disguise schemes).")
    if p["userinfo"] is not None:
        look = bool(re.search(r"[A-Za-z0-9-]+\.[A-Za-z]{2,}", p["userinfo"]))
        add("high" if look else "medium", "userinfo", "Has 'user@' before the host" + (": the part before @ looks like a domain, but the real destination is '" + host + "'." if look else ": the real destination is '" + host + "'."))
    if host:
        ip = None
        if ":" in host:
            try: ip = str(ipaddress.IPv6Address(host))
            except ValueError: pass
        else:
            try: ip = str(ipaddress.IPv4Address(host))
            except ValueError: ip = _numeric_host(host)
            if ip and not re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}", host):
                add("high", "obfuscated-ip", f"Host is an IP address written in a disguised form (decimal/hex/octal), resolving to {ip}.")
        if ip:
            add("medium", "ip-literal", f"Host is an IP address ({ip}) rather than a domain name.")
        if "%" in p["netloc"].rpartition("@")[2]:
            add("medium", "encoded-host", "Host contains percent-encoding.")
    if p["port"] is not None and p["port"] not in (80, 443):
        add("medium", "odd-port", f"Non-standard port {p['port']}.")
    if len(raw) > 2000: add("medium", "very-long", f"Very long URL ({len(raw)} characters).")
    elif len(raw) > 200: add("low", "long", f"Long URL ({len(raw)} characters).")
    labels = ascii_host.split(".") if ascii_host and not ip_like(ascii_host) else []
    if len(labels) >= 5:
        add("medium", "many-subdomains", f"{len(labels) - 2} subdomain levels; the real domain is at the right-hand end ({registrable(ascii_host)}).")
    if ascii_host.replace("xn--", "").count("-") >= 3:
        add("low", "many-hyphens", "Many hyphens in the host name.")
    if ascii_host in SHORTENERS or registrable(ascii_host) in SHORTENERS:
        add("low", "shortener", "Link shortener: the real destination is hidden and cannot be checked offline.")
    if labels and labels[-1] in ("zip", "mov"):
        add("low", "confusable-tld", f".{labels[-1]} is also a file extension, often used in look-alike links.")
    # homograph / IDN
    for lab in labels:
        if lab.startswith("xn--"):
            dec = _to_unicode(lab)
            if dec == lab:
                add("medium", "bad-punycode", f"Label '{lab}' looks like punycode but does not decode.")
                continue
            add("medium", "punycode", f"Internationalised label '{lab}' displays as '{dec}'.")
            lab = dec
        sc = _scripts(lab)
        if len(sc) > 1:
            add("high", "mixed-script", f"Label '{lab}' mixes scripts ({', '.join(sorted(sc))}): a classic homograph trick.")
        elif sc and sc != {"LATIN"} and all(c in CONF or not c.isalpha() or c.isdigit() or c == "-" for c in lab):
            add("high", "whole-script-confusable", f"Label '{lab}' is written entirely in {next(iter(sc)).title()} letters that look like Latin ones.")
    if any(ord(c) > 127 for c in host) and not any(f["code"] in ("punycode", "mixed-script") for f in flags):
        add("medium", "non-ascii-host", "Host contains non-ASCII characters.")
    # brand look-alikes
    if brands is not None:
        if isinstance(brands, str): brands = [b for b in re.split(r"[,\s]+", brands) if b]
        if not isinstance(brands, list) or not all(isinstance(b, str) for b in brands) or len(brands) > 20:
            raise ValueError("brand_domains must be a string or an array of up to 20 strings")
        reg = registrable(ascii_host)
        for b in brands:
            bd = _to_ascii(b.strip().lower().replace("https://", "").replace("http://", "").split("/")[0])
            if not bd or "." not in bd:
                raise ValueError(f"brand domain must look like example.com, got {b!r}")
            if ascii_host == bd or ascii_host.endswith("." + bd):
                continue  # genuine brand host or its subdomain
            bname = bd.split(".")[0]
            hit = None
            if ("." + bd + ".") in ("." + ascii_host + ".") or ascii_host.startswith(bd + "."):
                hit = f"contains the brand domain '{bd}' but the real domain is '{reg}'"
            else:
                for lab in labels[:-1]:
                    sk = _skeleton(_to_unicode(lab))
                    toks = [_skeleton(x) for x in _to_unicode(lab).split("-") if x]
                    if sk == bname and _to_unicode(lab).lower() != bname:
                        hit = f"label '{lab}' is a look-alike spelling of '{bname}' (swapped look-alike characters)"
                    elif lab == bname:
                        hit = f"uses the brand name '{bname}' under a different domain '{reg}'"
                    elif bname in toks or (len(bname) >= 5 and bname in lab):
                        hit = f"label '{lab}' embeds the brand name '{bname}' but the domain is '{reg}'"
                    elif len(bname) >= 5 and _lev(sk, bname) <= 2 and abs(len(sk) - len(bname)) <= 2:
                        hit = f"label '{lab}' is within 2 edits of '{bname}' (typosquat pattern)"
                    elif len(bname) >= 3 and _lev(sk, bname) == 1 and len(sk) >= 3:
                        hit = f"label '{lab}' is one character away from '{bname}' (typosquat pattern)"
                    if hit: break
            if hit:
                add("high", "brand-lookalike", f"Possible look-alike of {bd}: {hit}.")
            elif reg != bd and registrable(bd) == bd and _lev(reg.split(".")[0], bname) == 0:
                add("medium", "brand-different-tld", f"Same name as {bd} but a different ending ('{reg}').")
    score = sum({"high": 3, "medium": 2, "low": 1}[f["severity"]] for f in flags)
    verdict = "no red flags found" if not flags else ("high risk" if any(f["severity"] == "high" for f in flags) else "suspicious" if score >= 3 else "minor notes")
    return {"verdict": verdict, "host": ascii_host, "host_display": uni_host, "registrable_domain_guess": registrable(ascii_host) if labels else "",
            "red_flags": flags[:50], "notes": notes,
            "note": "Offline string analysis only: no reputation, redirect or certificate checks. 'no red flags found' does not mean safe."}


def ip_like(h):
    return bool(re.fullmatch(r"[\d.]+", h)) or ":" in h


@s.tool("parse_url",
        "Split a URL into scheme, userinfo, host, port, path, query parameters and fragment (offline; never fetches). Shows the real host even for 'user@' tricks.",
        {"url": {"type": "string"}}, ["url"])
def parse_url(url):
    p, notes = _split(url)
    params = []
    for x in _pairs(p["query"])[:100]:
        k, _, v = x.partition("=")
        params.append({"name": urllib.parse.unquote_plus(k), "value": urllib.parse.unquote_plus(v)[:200], "tracking": _is_tracking(urllib.parse.unquote_plus(k))})
    return {"scheme": p["scheme"], "userinfo_present": p["userinfo"] is not None, "host": p["host"], "host_ascii": _to_ascii(p["host"]), "port": p["port"],
            "path": p["path"][:1000], "query_params": params, "fragment": p["fragment"][:200], "notes": notes}


@s.tool("strip_tracking",
        "Remove tracking parameters (utm_*, fbclid, gclid, msclkid, mc_eid, mc_cid, yclid, _hsenc, ...) from a URL and list what was removed. Other parameters and the fragment are kept as-is.",
        {"url": {"type": "string"}}, ["url"])
def strip_tracking(url):
    u = _clean(url)
    m = re.match(r"^([^?#]*)(?:\?([^#]*))?(#.*)?$", u, re.S)
    base, q, frag = m.group(1), m.group(2), m.group(3) or ""
    if q is None:
        return {"url": u, "removed": [], "changed": False}
    kept, removed = [], []
    for x in q.split("&"):
        if x and _is_tracking(_key(x)): removed.append(_key(x))
        elif x: kept.append(x)
    out = base + ("?" + "&".join(kept) if kept else "") + frag
    return {"url": out, "removed": removed, "changed": bool(removed)}


@s.tool("normalise_url",
        "Normalise a URL for comparison: lower-case scheme/host, punycode host, drop default port and trailing dot, resolve ./.. segments, tidy %-encoding, sort query parameters. Optional strip_tracking and drop_fragment. Keeps user@ so tricks stay visible.",
        {"url": {"type": "string"}, "strip_tracking": {"type": "boolean"}, "drop_fragment": {"type": "boolean"}}, ["url"])
def normalise_url(url, strip_tracking=False, drop_fragment=False):
    out, removed, notes = normalise(url, strip_tracking, keep_fragment=not drop_fragment)
    return {"normalised": out, "removed_tracking": removed, "notes": notes}


@s.tool("same_url",
        "Do two URLs point at the same place after normalisation? By default ignores tracking parameters, fragment and parameter order. A trailing slash on a non-empty path is treated as different.",
        {"a": {"type": "string"}, "b": {"type": "string"}, "ignore_tracking": {"type": "boolean"}, "ignore_fragment": {"type": "boolean"}}, ["a", "b"])
def same_url(a, b, ignore_tracking=True, ignore_fragment=True):
    na = normalise(a, ignore_tracking, not ignore_fragment)[0]
    nb = normalise(b, ignore_tracking, not ignore_fragment)[0]
    return {"same": na == nb, "a_normalised": na, "b_normalised": nb}


@s.tool("red_flags",
        "Offline red-flag check of a URL: user@ tricks, IP literals (including disguised forms), odd ports, very long URLs, many subdomains, punycode, mixed-script/homograph labels, dangerous schemes, and look-alikes of brand domains you supply (e.g. ['example.com']). Cannot check reputation: 'none found' is not 'safe'.",
        {"url": {"type": "string"}, "brand_domains": {"type": "array", "items": {"type": "string"}, "description": "domains to compare against, e.g. your bank's real domain"}}, ["url"])
def red_flags(url, brand_domains=None):
    return red_flags_for(url, brand_domains)


if __name__ == "__main__":
    s.run()
