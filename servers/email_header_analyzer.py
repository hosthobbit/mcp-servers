#!/usr/bin/env python3
"""MCP server: analyse raw email headers (pasted text or a local .eml file under MCP_ROOT): parsed fields, Received-chain delays, SPF/DKIM/DMARC verdicts and spoofing signals.

Offline and read-only; only the header block is read (the body is ignored). Limits: everything is heuristic. Received and
Authentication-Results lines below the first hop you trust can be forged by the sender, so verdicts are only as trustworthy as the
server that wrote them; spoof signals are leads to investigate, not proof (mailing lists and legitimate senders trip several).
Signatures are not cryptographically verified here, and no DNS lookups are made.
"""
import datetime, email.header, email.parser, email.policy, email.utils, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _sandbox

s = Server("email-header-analyzer", "0.1.0")
MAX_HEADER_BYTES = 200 * 1024
MAX_LIST = 50
NOTE = "Heuristics only: these are leads, not proof. Headers added below your own mail server's hop can be forged, and legitimate mail (lists, forwarding, ESPs) trips several signals."


def _text(headers, path):
    if bool(headers) == bool(path):
        raise ValueError("give exactly one of headers or path")
    if path:
        t = _sandbox.read_text(path)
    else:
        if not isinstance(headers, str):
            raise ValueError("headers must be a string")
        t = headers
    t = t.replace("\r\n", "\n").replace("\r", "\n").lstrip("\n")
    t = re.split(r"\n\n", t, maxsplit=1)[0]  # header block only
    if len(t.encode("utf-8", "replace")) > MAX_HEADER_BYTES:
        raise ValueError(f"header block too large (limit {MAX_HEADER_BYTES} bytes)")
    if not re.search(r"^[!-9;-~]+:", t, re.M):
        raise ValueError("no email headers found (expected lines like 'From: ...')")
    return t


def _msg(t):
    return email.parser.Parser(policy=email.policy.compat32).parsestr(t, headersonly=True)


def _dec(v):
    if v is None:
        return None
    v = str(v)
    try:
        v = str(email.header.make_header(email.header.decode_header(v)))
    except Exception:
        pass
    return re.sub(r"\s+", " ", v).strip()


def _all(m, name):
    return [re.sub(r"\s+", " ", str(v)).strip() for v in (m.get_all(name) or [])]


def _addrs(values):
    out = []
    for name, addr in email.utils.getaddresses([_dec(v) for v in values]):
        if addr or name:
            out.append({"name": name, "address": addr.lower()})
    return out


def _domain(addr):
    return addr.rsplit("@", 1)[1].lower().strip(">").rstrip(".") if addr and "@" in addr else ""


def _date(v):
    try:
        d = email.utils.parsedate_to_datetime(v)
    except (TypeError, ValueError, IndexError):
        return None
    if d is None:
        return None
    if d.tzinfo is None:
        d = d.replace(tzinfo=datetime.timezone.utc)
    return d


def _iso(d):
    return d.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if d else None


# ---------------------------------------------------------------- parse_headers
def parse_headers_text(t):
    m = _msg(t)
    one = lambda n: (_dec(m.get(n)) or None)
    frm, to, cc, rp = _addrs(_all(m, "From")), _addrs(_all(m, "To")), _addrs(_all(m, "Cc")), _addrs(_all(m, "Reply-To"))
    d = _date(m.get("Date", ""))
    out = {"from": frm[:MAX_LIST], "to": to[:MAX_LIST], "cc": cc[:MAX_LIST], "reply_to": rp[:MAX_LIST], "subject": one("Subject"),
           "date": m.get("Date"), "date_utc": _iso(d), "message_id": one("Message-ID"), "return_path": one("Return-Path"), "sender": one("Sender"),
           "x_mailer": one("X-Mailer") or one("User-Agent"), "received_count": len(m.get_all("Received") or []), "header_count": len(m.keys()),
           "more_not_shown": {k: max(0, len(v) - MAX_LIST) for k, v in (("to", to), ("cc", cc)) if len(v) > MAX_LIST}, "note": NOTE}
    out["more_not_shown"] = {k: v for k, v in out["more_not_shown"].items() if v}
    return out


@s.tool("parse_headers", "Parse raw email headers (pasted text or a .eml under MCP_ROOT): From, To, Cc, Reply-To, Subject, Date, Message-ID, Return-Path, counts. Header block only; offline.",
        {"headers": {"type": "string", "description": "raw header text (give this OR path)"}, "path": {"type": "string", "description": ".eml file inside MCP_ROOT"}})
def parse_headers(headers=None, path=None):
    return parse_headers_text(_text(headers, path))


# ---------------------------------------------------------------- hop_delays
def _hop(v):
    body, _, ds = v.rpartition(";")
    if not body:
        body, ds = v, ""
    frm = re.match(r"\s*from\s+(\S+)", body, re.I)
    by = re.search(r"\bby\s+(\S+)", body, re.I)
    wi = re.search(r"\bwith\s+(\S+)", body, re.I)
    ip = re.search(r"\[((?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{3,})\]", body)
    d = _date(ds.strip()) if ds.strip() else None
    return {"from": frm.group(1) if frm else None, "by": by.group(1) if by else None, "with": wi.group(1) if wi else None,
            "ip": ip.group(1) if ip else None, "time_utc": _iso(d), "_t": d}


def hop_delays_text(t):
    recv = _all(_msg(t), "Received")
    if not recv:
        raise ValueError("no Received headers found")
    hops = [_hop(v) for v in reversed(recv)]  # oldest first: the top Received header is the most recent hop
    prev, worst, flagged = None, None, []
    for i, h in enumerate(hops, 1):
        h["hop"] = i
        h["delay_seconds"] = None
        if h["_t"] and prev is not None:
            h["delay_seconds"] = int((h["_t"] - prev).total_seconds())
            if h["delay_seconds"] < 0:
                flagged.append(f"hop {i} is dated {-h['delay_seconds']}s before the previous hop (clock skew, or a forged/misordered header)")
            elif worst is None or h["delay_seconds"] > worst["delay_seconds"]:
                worst = h
        if h["_t"]:
            prev = h["_t"]
    known = [h["_t"] for h in hops if h["_t"]]
    total = int((known[-1] - known[0]).total_seconds()) if len(known) >= 2 else None
    for h in hops:
        h.pop("_t")
    out = {"hops_oldest_first": hops[:MAX_LIST], "hop_count": len(hops), "total_seconds": total,
           "biggest_delay": ({"hop": worst["hop"], "seconds": worst["delay_seconds"], "from": worst["from"], "by": worst["by"]} if worst and worst["delay_seconds"] > 0 else None),
           "unparsed_dates": sum(1 for h in hops if not h["time_utc"]), "warnings": flagged[:MAX_LIST],
           "note": "Order is read from the header block (top = latest hop). Delays use each server's own clock, so small or negative values can be clock skew. " + NOTE}
    return out


@s.tool("hop_delays", "Read the Received chain of raw headers oldest-first: per-hop server, protocol, IP, time and delay, the biggest delay and total transit time. Flags out-of-order timestamps.",
        {"headers": {"type": "string"}, "path": {"type": "string"}})
def hop_delays(headers=None, path=None):
    return hop_delays_text(_text(headers, path))


# ---------------------------------------------------------------- auth_results
METHODS = ("spf", "dkim", "dmarc", "arc", "dkim-atps", "compauth", "auth", "iprev")


def _auth_clauses(value):
    parts = [p.strip() for p in value.split(";") if p.strip()]
    host = parts[0] if parts and "=" not in parts[0].split()[0] else None
    out = []
    for p in parts[1 if host else 0:]:
        m = re.match(r"^([A-Za-z][\w-]*)\s*=\s*([\w-]+)\s*(.*)$", p, re.S)
        if not m or m.group(1).lower() not in METHODS:
            continue
        props = dict((k.lower(), v.strip('"<>')) for k, v in re.findall(r"\b((?:header|smtp|policy|body)\.[\w-]+)\s*=\s*(\"[^\"]*\"|\S+)", m.group(3)))
        paren = re.search(r"\(([^)]*)\)", m.group(3))
        out.append({"method": m.group(1).lower(), "result": m.group(2).lower(), "properties": props, "comment": paren.group(1)[:160] if paren else None})
    return host.split()[0] if host else None, out


def auth_results_text(t):
    m = _msg(t)
    ar = []
    for v in _all(m, "Authentication-Results") + _all(m, "ARC-Authentication-Results"):
        host, cl = _auth_clauses(v)
        ar.append({"header": "Authentication-Results", "server": host, "results": cl})
    spf_hdr = []
    for v in _all(m, "Received-SPF"):
        r = re.match(r"^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b\s*(?:\(([^)]*)\))?", v, re.I)
        kv = dict((k.lower(), x.strip('"')) for k, x in re.findall(r"\b(client-ip|envelope-from|helo|identity|receiver|mechanism)\s*=\s*(\"[^\"]*\"|[^;\s]+)", v, re.I))
        spf_hdr.append({"result": r.group(1).lower() if r else "unparsed", "comment": (r.group(2) or "")[:160] if r else None, **kv})
    dkim_sigs = []
    for v in _all(m, "DKIM-Signature"):
        kv = dict((k.lower(), x) for k, x in re.findall(r"\b([a-z]{1,2})=([^;]*)", v))
        dkim_sigs.append({"domain": kv.get("d", "").strip(), "selector": kv.get("s", "").strip(), "algorithm": kv.get("a", "").strip()})
    summary = {}
    for meth in ("spf", "dkim", "dmarc"):
        vals = [c["result"] for a in ar if a["header"] == "Authentication-Results" for c in a["results"] if c["method"] == meth]
        if meth == "spf" and not vals:
            vals = [x["result"] for x in spf_hdr]
        summary[meth] = vals[0] if vals else "not reported"
        if len(set(vals)) > 1:
            summary[meth] = f"{vals[0]} (conflicting: {', '.join(sorted(set(vals)))})"
    return {"summary": summary, "authentication_results": ar[:MAX_LIST], "received_spf": spf_hdr[:MAX_LIST],
            "dkim_signatures_present": dkim_sigs[:MAX_LIST],
            "note": "Verdicts are what the receiving server wrote into the headers; DKIM signatures listed here are present, not verified. Only trust Authentication-Results added by your own provider (its authserv-id). " + NOTE}


@s.tool("auth_results", "Extract SPF / DKIM / DMARC verdicts from Authentication-Results and Received-SPF headers (plus the DKIM-Signature domains present). Reads what the receiving server recorded; verifies nothing itself.",
        {"headers": {"type": "string"}, "path": {"type": "string"}})
def auth_results(headers=None, path=None):
    return auth_results_text(_text(headers, path))


# ---------------------------------------------------------------- spoof_signals
def _related(a, b):
    return bool(a and b and (a == b or a.endswith("." + b) or b.endswith("." + a)))


def spoof_signals_text(t, now=None):
    m = _msg(t)
    now = now or datetime.datetime.now(datetime.timezone.utc)
    sig = []

    def add(level, name, detail):
        sig.append({"level": level, "signal": name, "detail": detail})
    froms = _all(m, "From")
    if len(froms) > 1:
        add("lead", "multiple-from-headers", f"{len(froms)} From headers; receivers may display a different one than they authenticate")
    fa = _addrs(froms)
    fdom = _domain(fa[0]["address"]) if fa else ""
    if not fa:
        add("lead", "missing-from", "no usable From header")
    for a in fa[:1]:
        found = re.findall(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", a["name"])
        for x in found:
            if x.lower() != a["address"]:
                add("lead", "display-name-address", f"display name contains {x.lower()} but the real address is {a['address']}")
    if fdom.startswith("xn--") or ".xn--" in fdom or any(ord(c) > 127 for c in fdom):
        add("lead", "idn-from-domain", f"From domain {fdom} uses internationalised characters (check for look-alike letters)")
    rp = _dec(m.get("Return-Path"))
    rdom = _domain(re.sub(r"[<>\s]", "", rp)) if rp else ""
    if rp and not rdom and rp.strip("<> ") != "":
        add("info", "odd-return-path", f"Return-Path {rp[:60]!r} has no domain")
    if fdom and rdom and not _related(fdom, rdom):
        add("lead", "from-vs-return-path", f"From domain {fdom} differs from Return-Path domain {rdom} (normal for bulk senders/ESPs; suspicious if SPF/DMARC also fail)")
    repl = _addrs(_all(m, "Reply-To"))
    for a in repl[:1]:
        rd = _domain(a["address"])
        if fdom and rd and not _related(fdom, rd):
            add("lead", "from-vs-reply-to", f"Reply-To domain {rd} differs from From domain {fdom}: replies go somewhere else")
    mid = _dec(m.get("Message-ID"))
    if not mid:
        add("lead", "missing-message-id", "no Message-ID (nearly all real mail servers add one)")
    else:
        md = _domain(mid.strip("<> "))
        if fdom and md and not _related(fdom, md):
            add("info", "message-id-domain", f"Message-ID domain {md} differs from From domain {fdom} (common with hosted mail providers)")
    dv = m.get("Date")
    d = _date(dv) if dv else None
    if not dv:
        add("lead", "missing-date", "no Date header")
    elif d is None:
        add("lead", "unparsable-date", f"Date header {str(dv)[:60]!r} cannot be parsed")
    elif d > now + datetime.timedelta(minutes=10):
        add("lead", "date-in-future", f"Date {_iso(d)} is {int((d - now).total_seconds() // 3600)} hour(s) in the future")
    recv = [_hop(v) for v in _all(m, "Received")]
    ts = [h["_t"] for h in recv if h["_t"]]
    if ts and max(ts) > now + datetime.timedelta(minutes=10):
        add("lead", "received-in-future", "a Received header is dated in the future")
    if d and ts and abs((min(ts) - d).total_seconds()) > 86400 * 2:
        add("info", "date-vs-received", f"Date header differs from the earliest Received time by more than 2 days")
    au = auth_results_text(t)["summary"]
    for meth, v in au.items():
        if v.split(" ")[0] in ("fail", "softfail", "permerror", "temperror"):
            add("lead", f"{meth}-{v.split(' ')[0]}", f"{meth.upper()} reported as {v}")
    if all(v == "not reported" for v in au.values()):
        add("info", "no-auth-results", "no SPF/DKIM/DMARC results in the headers, so authentication cannot be judged")
    n_lead = sum(1 for x in sig if x["level"] == "lead")
    return {"signals": sig[:MAX_LIST], "lead_count": n_lead, "assessment": "no leads found in these headers (not proof the mail is genuine)" if not n_lead else f"{n_lead} lead(s) worth checking; none is proof of spoofing on its own",
            "from_domain": fdom or None, "return_path_domain": rdom or None, "note": NOTE}


@s.tool("spoof_signals", "Heuristic spoofing leads in raw headers: From vs Return-Path vs Reply-To domain mismatch, display name containing a different address, missing Message-ID/Date, future dates, look-alike (IDN) domains, failed auth verdicts. Leads, not proof.",
        {"headers": {"type": "string"}, "path": {"type": "string"}})
def spoof_signals(headers=None, path=None):
    return spoof_signals_text(_text(headers, path))


if __name__ == "__main__":
    s.run()
