#!/usr/bin/env python3
"""MCP server: read DMARC aggregate (RUA) report files (.xml, .xml.gz, .zip) from local disk and summarise pass/fail by source and disposition.

Read-only and offline: files must sit inside MCP_ROOT and are never uploaded. XML is parsed with the standard library after rejecting
DOCTYPE/ENTITY declarations (no entity expansion) and non-UTF-8 encodings; compressed input is capped (default 5 MB compressed, 20 MB
expanded). Limits: aggregate reports only (not forensic/RUF), RFC 7489 Appendix C layout; source IPs are not looked up (no reverse DNS),
so you must judge whether a failing source is a legitimate sender yourself; counts are what the reporting receiver claimed.
"""
import collections, datetime, gzip, ipaddress, os, re, sys, zipfile
import xml.etree.ElementTree as ET
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _sandbox

s = Server("dmarc-report-reader", "0.1.0")
MAX_COMPRESSED = 5 * 1024 * 1024
MAX_XML = 20 * 1024 * 1024
MAX_RECORDS = 200000
MAX_LIST = 50
MAX_FILES = 20
NOTE = "Counts are as reported by the receiving mail provider, one report per provider per period; a failing source is a lead to investigate (it may be a legitimate sender missing SPF/DKIM), not proof of abuse."


# ---------------------------------------------------------------- loading
def _read_bytes(path):
    if not isinstance(path, str) or not path.strip():
        raise ValueError("path is required")
    full = _sandbox.safe_path(path)
    if not os.path.isfile(full):
        raise ValueError(f"not a file: {path}")
    if os.path.getsize(full) > MAX_COMPRESSED:
        raise ValueError(f"file too large (limit {MAX_COMPRESSED} bytes)")
    with open(full, "rb") as f:
        raw = f.read(MAX_COMPRESSED + 1)
    return raw


def _limited(fh, name):
    b = fh.read(MAX_XML + 1)
    if len(b) > MAX_XML:
        raise ValueError(f"{name}: expands to more than {MAX_XML} bytes; refusing (possible decompression bomb)")
    return b


def load_xml_bytes(path):
    raw = _read_bytes(path)
    if raw[:2] == b"\x1f\x8b":
        import io
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as g:
            try:
                return _limited(g, path)
            except (OSError, EOFError) as e:
                raise ValueError(f"bad gzip file: {e}")
    if raw[:4] == b"PK\x03\x04":
        import io
        try:
            z = zipfile.ZipFile(io.BytesIO(raw))
        except zipfile.BadZipFile as e:
            raise ValueError(f"bad zip file: {e}")
        members = [i for i in z.infolist() if not i.is_dir() and i.filename.lower().endswith(".xml")]
        if not members:
            raise ValueError("zip contains no .xml file")
        info = members[0]
        if info.file_size > MAX_XML:
            raise ValueError(f"zip member too large (limit {MAX_XML} bytes)")
        try:
            with z.open(info) as fh:
                return _limited(fh, info.filename)
        except (RuntimeError, zipfile.BadZipFile, NotImplementedError) as e:
            raise ValueError(f"cannot read zip member: {e}")
    if len(raw) > MAX_XML:
        raise ValueError("file too large")
    return raw


def parse_xml(b):
    if b"\x00" in b[:4096] or b[:2] in (b"\xff\xfe", b"\xfe\xff"):
        raise ValueError("only UTF-8/ASCII XML is accepted (UTF-16/32 refused)")
    head = b.lower()
    if b"<!doctype" in head or b"<!entity" in head:
        raise ValueError("refusing XML with a DOCTYPE or ENTITY declaration (entity-expansion defence); DMARC reports do not need them")
    try:
        root = ET.fromstring(b)
    except ET.ParseError as e:
        raise ValueError(f"not valid XML: {e}")
    for el in root.iter():  # drop namespaces
        if isinstance(el.tag, str) and "}" in el.tag:
            el.tag = el.tag.split("}", 1)[1]
    if root.tag != "feedback":
        raise ValueError("not a DMARC aggregate report (root element is not <feedback>)")
    return root


def _t(el, path, default=""):
    x = el.find(path) if el is not None else None
    return (x.text or "").strip() if x is not None and x.text else default


def _int(v, default=0):
    try:
        return max(0, int(v))
    except (TypeError, ValueError):
        return default


def _iso(ts):
    try:
        return datetime.datetime.fromtimestamp(int(ts), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _ip(v):
    try:
        return str(ipaddress.ip_address(v.strip()))
    except ValueError:
        return "invalid:" + re.sub(r"[^\w.:-]", "?", v)[:40]


def parse_report(b):
    root = parse_xml(b)
    md, pp = root.find("report_metadata"), root.find("policy_published")
    rep = {"org": _t(md, "org_name"), "report_id": _t(md, "report_id"), "begin": _int(_t(md, "date_range/begin"), None), "end": _int(_t(md, "date_range/end"), None),
           "domain": _t(pp, "domain"), "policy": {k: _t(pp, k) for k in ("p", "sp", "pct", "adkim", "aspf", "fo") if _t(pp, k)}, "records": [], "truncated": False}
    for i, r in enumerate(root.findall("record")):
        if i >= MAX_RECORDS:
            rep["truncated"] = True
            break
        row = r.find("row")
        pe = row.find("policy_evaluated") if row is not None else None
        rep["records"].append({
            "ip": _ip(_t(row, "source_ip")), "count": _int(_t(row, "count")), "disposition": (_t(pe, "disposition") or "unknown").lower(),
            "dkim": (_t(pe, "dkim") or "unknown").lower(), "spf": (_t(pe, "spf") or "unknown").lower(),
            "header_from": _t(r, "identifiers/header_from").lower(),
            "reasons": [_t(x, "type") for x in (pe.findall("reason") if pe is not None else []) if _t(x, "type")][:5]})
    return rep


def load_report(path):
    rep = parse_report(load_xml_bytes(path))
    rep["file"] = path
    return rep


# ---------------------------------------------------------------- aggregation
def _passes(r):
    return r["dkim"] == "pass" or r["spf"] == "pass"


def totals(records):
    t = {"messages": 0, "dmarc_pass": 0, "dmarc_fail": 0, "spf_aligned_pass": 0, "dkim_aligned_pass": 0, "spf_aligned_fail": 0, "dkim_aligned_fail": 0}
    for r in records:
        c = r["count"]
        t["messages"] += c
        t["dmarc_pass" if _passes(r) else "dmarc_fail"] += c
        t["spf_aligned_pass" if r["spf"] == "pass" else "spf_aligned_fail"] += c
        t["dkim_aligned_pass" if r["dkim"] == "pass" else "dkim_aligned_fail"] += c
    t["dmarc_pass_percent"] = round(100 * t["dmarc_pass"] / t["messages"], 1) if t["messages"] else None
    return t


def disposition_counts(records):
    d = collections.Counter()
    for r in records:
        d[r["disposition"]] += r["count"]
    return dict(d.most_common())


def sources(records, only_dmarc_fail=False):
    agg = {}
    for r in records:
        if r["spf"] == "pass" and r["dkim"] == "pass":
            continue
        if only_dmarc_fail and _passes(r):
            continue
        a = agg.setdefault(r["ip"], {"source_ip": r["ip"], "messages": 0, "spf_align_fail": 0, "dkim_align_fail": 0, "both_fail": 0, "dispositions": collections.Counter(), "header_from": set()})
        c = r["count"]
        a["messages"] += c
        if r["spf"] != "pass":
            a["spf_align_fail"] += c
        if r["dkim"] != "pass":
            a["dkim_align_fail"] += c
        if not _passes(r):
            a["both_fail"] += c
        a["dispositions"][r["disposition"]] += c
        if r["header_from"]:
            a["header_from"].add(r["header_from"])
    out = sorted(agg.values(), key=lambda a: (-a["both_fail"], -a["messages"], a["source_ip"]))
    for a in out:
        a["dispositions"] = dict(a["dispositions"].most_common())
        a["header_from"] = sorted(a["header_from"])[:5]
    return out


def _range(reps):
    b = [r["begin"] for r in reps if r["begin"] is not None]
    e = [r["end"] for r in reps if r["end"] is not None]
    return {"begin": _iso(min(b)) if b else None, "end": _iso(max(e)) if e else None}


def _capped(lst, limit):
    limit = _limit(limit)
    return lst[:limit], max(0, len(lst) - limit)


def _limit(n):
    if n is None:
        return 20
    if not isinstance(n, int) or isinstance(n, bool) or n < 1:
        raise ValueError("limit must be a positive integer")
    return min(n, MAX_LIST)


# ---------------------------------------------------------------- tools
@s.tool("summarise_report", "Summarise one DMARC aggregate report file (.xml, .xml.gz or .zip under MCP_ROOT): reporting org, date range (UTC), domain, published policy, and totals of messages passing/failing DMARC, SPF alignment and DKIM alignment.",
        {"path": {"type": "string", "description": "report file inside MCP_ROOT"}}, ["path"])
def summarise_report(path):
    r = load_report(path)
    out = {"org": r["org"], "report_id": r["report_id"], "date_range_utc": _range([r]), "domain": r["domain"], "policy_published": r["policy"],
           "records": len(r["records"]), "totals": totals(r["records"]), "dispositions": disposition_counts(r["records"]), "note": NOTE}
    if r["truncated"]:
        out["warning"] = f"only the first {MAX_RECORDS} records were read"
    return out


@s.tool("failing_sources", "List source IPs whose mail failed SPF and/or DKIM alignment in one report, with message counts and dispositions (worst first). No reverse DNS is done.",
        {"path": {"type": "string"}, "only_dmarc_fail": {"type": "boolean", "description": "true = only sources where BOTH SPF and DKIM alignment failed (the mail failed DMARC); default false"},
         "limit": {"type": "integer", "description": f"max sources, default 20, at most {MAX_LIST}"}}, ["path"])
def failing_sources(path, only_dmarc_fail=False, limit=20):
    r = load_report(path)
    src = sources(r["records"], bool(only_dmarc_fail))
    shown, more = _capped(src, limit)
    return {"domain": r["domain"], "date_range_utc": _range([r]), "sources_with_failures": len(src), "sources": shown, "more_not_shown": more, "note": NOTE}


@s.tool("by_disposition", "Count messages per disposition (none / quarantine / reject) in one report, with the top source IPs for each.",
        {"path": {"type": "string"}, "limit": {"type": "integer", "description": "top IPs per disposition, default 20, max 50"}}, ["path"])
def by_disposition(path, limit=20):
    r = load_report(path)
    lim = _limit(limit)
    out = {}
    for disp, n in disposition_counts(r["records"]).items():
        ips = collections.Counter()
        for x in r["records"]:
            if x["disposition"] == disp:
                ips[x["ip"]] += x["count"]
        out[disp] = {"messages": n, "top_sources": [{"source_ip": ip, "messages": c} for ip, c in ips.most_common(lim)]}
    return {"domain": r["domain"], "policy_published": r["policy"], "by_disposition": out, "note": NOTE}


@s.tool("merge_reports", f"Merge several DMARC aggregate report files (up to {MAX_FILES}): combined totals, dispositions, reporters, and worst failing sources. Duplicate report ids from the same reporter are counted once; unreadable files are listed, not fatal.",
        {"paths": {"type": "array", "items": {"type": "string"}, "description": f"report files inside MCP_ROOT (max {MAX_FILES})"},
         "limit": {"type": "integer", "description": "max failing sources, default 20, max 50"}}, ["paths"])
def merge_reports(paths, limit=20):
    if not isinstance(paths, list) or not paths or not all(isinstance(p, str) for p in paths):
        raise ValueError("paths must be a non-empty list of strings")
    if len(paths) > MAX_FILES:
        raise ValueError(f"at most {MAX_FILES} files per call")
    reps, errors, dupes, seen = [], [], [], set()
    for p in paths:
        try:
            r = load_report(p)
        except ValueError as e:
            errors.append({"file": p, "error": str(e)[:200]}); continue
        key = (r["org"], r["report_id"]) if r["report_id"] else None
        if key and key in seen:
            dupes.append(p); continue
        if key:
            seen.add(key)
        reps.append(r)
    if not reps:
        raise ValueError("no readable reports: " + "; ".join(f"{e['file']}: {e['error']}" for e in errors[:3]))
    recs = [x for r in reps for x in r["records"]]
    src = sources(recs)
    shown, more = _capped(src, limit)
    orgs = collections.Counter()
    for r in reps:
        orgs[r["org"] or "unknown"] += sum(x["count"] for x in r["records"])
    return {"files_read": len(reps), "duplicates_skipped": dupes[:MAX_LIST], "unreadable": errors[:MAX_LIST], "domains": sorted({r["domain"] for r in reps if r["domain"]})[:MAX_LIST],
            "date_range_utc": _range(reps), "totals": totals(recs), "dispositions": disposition_counts(recs),
            "reporters": [{"org": o, "messages": n} for o, n in orgs.most_common(MAX_LIST)], "sources_with_failures": len(src), "failing_sources": shown, "more_not_shown": more, "note": NOTE}


if __name__ == "__main__":
    s.run()
