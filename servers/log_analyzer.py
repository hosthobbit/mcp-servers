#!/usr/bin/env python3
"""MCP server: analyse nginx/apache access logs and simple ISO-timestamp app logs (read-only, streamed).

Supports combined and common log formats, with an optional trailing request time (nginx
`$request_time` as a bare number or `rt=`/`request_time=`/`urt=`). Lines that do not parse are
counted, not guessed. Limits: at most max_lines lines are read (default 200000) so very large logs
are analysed from the start only; bot detection is a keyword heuristic on the user-agent; IPs can
be masked with redact_ips; the file must sit inside MCP_ROOT.
"""
import collections, ipaddress, os, re, sys
from datetime import datetime
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _sandbox

s = Server("log-analyzer", "0.1.0")
MAX_LINES, MAX_FILE = 200000, 500 * 1024 * 1024
ACCESS = re.compile(r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<req>(?:[^"\\]|\\.)*)" (?P<status>\d{3}) (?P<bytes>\d+|-)'
                    r'(?: "(?P<ref>(?:[^"\\]|\\.)*)" "(?P<ua>(?:[^"\\]|\\.)*)")?(?P<rest>.*)$')
RT = re.compile(r'(?:\b(?:rt|request_time|urt)=)"?(\d+(?:\.\d+)?)"?|\s"?(\d+\.\d{1,6})"?\s*$')
APP = re.compile(r'^\[?(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\]?\s*(?P<rest>.*)$')
LEVEL = re.compile(r"\b(FATAL|CRITICAL|ERROR|ERR|WARN(?:ING)?|INFO|DEBUG|TRACE)\b", re.I)
BOT = re.compile(r"bot|crawl|spider|slurp|curl|wget|python-requests|python-urllib|httpclient|scrapy|headless|monitor|uptime|facebookexternalhit|preview|go-http-client|libwww|okhttp|java/", re.I)
IP4 = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.\d{1,3}\.\d{1,3}\b")
IP6 = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F]{1,4}\b")


def mask_ip(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if a.version == 4:
        p = ip.split(".")
        return f"{p[0]}.{p[1]}.x.x"
    return ":".join(a.exploded.split(":")[:2]) + ":x"


def mask_text(t):
    return IP6.sub(lambda m: mask_ip(m.group(0)), IP4.sub(lambda m: f"{m.group(1)}.{m.group(2)}.x.x", t))


def parse_access(line):
    m = ACCESS.match(line)
    if not m:
        return None
    req = m.group("req").split(" ")
    method, path = (req[0], req[1]) if len(req) >= 2 else ("-", m.group("req") or "-")
    rest = m.group("rest") or ""
    rt = RT.search(rest)
    t = None
    if rt:
        t = float(rt.group(1) or rt.group(2))
    ts = None
    try:
        ts = datetime.strptime(m.group("ts"), "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        pass
    return {"ip": m.group("ip"), "ts": ts, "method": method, "path": path.split("?")[0], "full_path": path,
            "status": int(m.group("status")), "ua": m.group("ua") or "", "rt": t}


def check_args(path, max_lines, limit=None):
    if not isinstance(max_lines, int) or isinstance(max_lines, bool) or max_lines < 1:
        raise ValueError("max_lines must be a positive integer")
    full = _sandbox.safe_path(path)
    if not os.path.isfile(full):
        raise ValueError(f"not a file: {path}")
    if os.path.getsize(full) > MAX_FILE:
        raise ValueError("log file too large (limit 500 MB)")
    if limit is not None and (not isinstance(limit, int) or isinstance(limit, bool) or limit < 1):
        raise ValueError("limit must be a positive integer")
    return full


def lines(full, max_lines):
    with open(full, encoding="utf-8", errors="replace") as f:
        for i, ln in enumerate(f):
            if i >= max_lines:
                yield None
                return
            yield ln.rstrip("\n")[:5000]


def entries(path, max_lines):
    """Return (records, stats) where records is a generator-free list of parsed access records (bounded)."""
    full = check_args(path, max_lines)
    recs, bad, total, trunc = [], 0, 0, False
    for ln in lines(full, min(max_lines, MAX_LINES)):
        if ln is None:
            trunc = True
            break
        if not ln.strip():
            continue
        total += 1
        r = parse_access(ln)
        if r:
            recs.append(r)
        else:
            bad += 1
    return recs, {"lines_read": total, "parsed": len(recs), "unparsed": bad, "truncated_at_max_lines": trunc}


PATH = {"path": {"type": "string", "description": "Log file relative to MCP_ROOT"},
        "max_lines": {"type": "integer", "description": f"Max lines to read (default {MAX_LINES})"}}


def top(counter, key, limit, redact=False):
    return [{key: (mask_ip(k) if redact else k), "count": c} for k, c in counter.most_common(limit)]


@s.tool("top_ips", "Top client IPs by request count in an access log. redact_ips masks them (a.b.x.x).",
        {**PATH, "limit": {"type": "integer"}, "redact_ips": {"type": "boolean"}}, ["path"])
def top_ips(path, limit=10, redact_ips=False, max_lines=MAX_LINES):
    check_args(path, max_lines, limit)
    recs, st = entries(path, max_lines)
    c = collections.Counter(r["ip"] for r in recs)
    if redact_ips:
        m = collections.Counter()
        for k, v in c.items():
            m[mask_ip(k)] += v
        c = m
    return {"top_ips": [{"ip": k, "count": v} for k, v in c.most_common(min(limit, 100))], "stats": st, "ips_redacted": bool(redact_ips)}


@s.tool("status_breakdown", "Count of responses per HTTP status and per class (2xx/3xx/4xx/5xx).", PATH, ["path"])
def status_breakdown(path, max_lines=MAX_LINES):
    recs, st = entries(path, max_lines)
    by = collections.Counter(r["status"] for r in recs)
    cls = collections.Counter(f"{r['status'] // 100}xx" for r in recs)
    return {"by_status": dict(sorted(by.items())), "by_class": dict(sorted(cls.items())), "stats": st}


@s.tool("top_404_paths", "Most requested paths that returned 404 (query strings stripped).",
        {**PATH, "limit": {"type": "integer"}}, ["path"])
def top_404_paths(path, limit=10, max_lines=MAX_LINES):
    check_args(path, max_lines, limit)
    recs, st = entries(path, max_lines)
    c = collections.Counter(r["path"][:200] for r in recs if r["status"] == 404)
    return {"top_404_paths": top(c, "path", min(limit, 100)), "total_404": sum(c.values()), "stats": st}


@s.tool("slow_requests", "Slowest requests, if the log has a request time (nginx $request_time as a trailing number, or rt=/request_time=). "
        "Optional threshold_seconds.", {**PATH, "limit": {"type": "integer"}, "threshold_seconds": {"type": "number"}, "redact_ips": {"type": "boolean"}}, ["path"])
def slow_requests(path, limit=10, threshold_seconds=0.0, redact_ips=False, max_lines=MAX_LINES):
    check_args(path, max_lines, limit)
    if not isinstance(threshold_seconds, (int, float)) or isinstance(threshold_seconds, bool) or threshold_seconds < 0:
        raise ValueError("threshold_seconds must be a number >= 0")
    recs, st = entries(path, max_lines)
    timed = [r for r in recs if r["rt"] is not None]
    if not timed:
        return {"slow_requests": [], "note": "No request-time field found in this log (looked for a trailing number, rt=, request_time=, urt=).", "stats": st}
    slow = sorted((r for r in timed if r["rt"] >= threshold_seconds), key=lambda r: -r["rt"])[:min(limit, 100)]
    return {"requests_with_time": len(timed), "slow_requests": [{"seconds": r["rt"], "status": r["status"], "method": r["method"], "path": r["full_path"][:200],
            "ip": mask_ip(r["ip"]) if redact_ips else r["ip"]} for r in slow], "stats": st}


@s.tool("bot_share", "Share of requests whose user-agent looks like a bot/crawler/script (keyword heuristic), plus top user-agents. Needs combined format.",
        {**PATH, "limit": {"type": "integer"}}, ["path"])
def bot_share(path, limit=10, max_lines=MAX_LINES):
    check_args(path, max_lines, limit)
    recs, st = entries(path, max_lines)
    with_ua = [r for r in recs if r["ua"]]
    if not with_ua:
        return {"note": "No user-agent field found (common log format has none).", "stats": st}
    bots = [r for r in with_ua if BOT.search(r["ua"]) or r["ua"] in ("-", "")]
    c = collections.Counter(r["ua"][:120] for r in bots)
    return {"requests_with_user_agent": len(with_ua), "bot_requests": len(bots), "bot_share_percent": round(100 * len(bots) / len(with_ua), 1),
            "top_bot_user_agents": top(c, "user_agent", min(limit, 50)), "stats": st, "note": "Heuristic: keyword match on user-agent; spoofed agents are not detected."}


@s.tool("requests_per_hour", "Histogram of requests per hour (bucket YYYY-MM-DD HH in the log's own time zone). Capped to 200 buckets.", PATH, ["path"])
def requests_per_hour(path, max_lines=MAX_LINES):
    recs, st = entries(path, max_lines)
    c = collections.Counter()
    for r in recs:
        if r["ts"]:
            c[r["ts"].strftime("%Y-%m-%d %H")] += 1
    hours = sorted(c.items())
    peak = max(c.items(), key=lambda kv: kv[1]) if c else None
    return {"buckets": len(hours), "histogram": [{"hour": h, "requests": n} for h, n in hours[:200]], "truncated_buckets": len(hours) > 200,
            "peak": {"hour": peak[0], "requests": peak[1]} if peak else None, "stats": st,
            "note": "Hours are in each line's own logged time zone (usually the server's)."}


@s.tool("error_lines", "Lines from a text/app log that look like errors (ERROR/FATAL/CRITICAL, or 5xx in access logs), with line numbers. "
        "Works on ISO-timestamp app logs ('2026-12-01T10:00:00Z ERROR msg'). Capped (default 20, max 200).",
        {**PATH, "limit": {"type": "integer"}, "include_warnings": {"type": "boolean"}, "redact_ips": {"type": "boolean"}}, ["path"])
def error_lines(path, limit=20, include_warnings=False, redact_ips=False, max_lines=MAX_LINES):
    full = check_args(path, max_lines, limit)
    limit = min(limit, 200)
    bad = {"ERROR", "ERR", "FATAL", "CRITICAL"} | ({"WARN", "WARNING"} if include_warnings else set())
    out, levels, seen, trunc = [], collections.Counter(), 0, False
    for i, ln in enumerate(lines(full, min(max_lines, MAX_LINES)), 1):
        if ln is None:
            trunc = True
            break
        a = parse_access(ln)
        hit = None
        if a:
            if a["status"] >= 500:
                hit = f"HTTP {a['status']}"
        else:
            m = APP.match(ln)
            lv = LEVEL.search(m.group("rest")[:80] if m else ln[:80])
            if lv:
                lvl = lv.group(1).upper()
                levels[lvl] += 1
                if lvl in bad:
                    hit = lvl
        if hit:
            seen += 1
            if len(out) < limit:
                txt = ln[:300]
                out.append({"line": i, "kind": hit, "text": mask_text(txt) if redact_ips else txt})
    return {"matches": seen, "lines": out, "results_capped": seen > len(out), "level_counts_in_app_lines": dict(levels), "truncated_at_max_lines": trunc}


@s.tool("summary", "One-shot overview of an access log: counts, status classes, top 5 IPs, top 5 404 paths, bot share, time range.",
        {**PATH, "redact_ips": {"type": "boolean"}}, ["path"])
def summary(path, redact_ips=False, max_lines=MAX_LINES):
    recs, st = entries(path, max_lines)
    ts = [r["ts"] for r in recs if r["ts"]]
    ips = collections.Counter(mask_ip(r["ip"]) if redact_ips else r["ip"] for r in recs)
    cls = collections.Counter(f"{r['status'] // 100}xx" for r in recs)
    n404 = collections.Counter(r["path"][:200] for r in recs if r["status"] == 404)
    uas = [r for r in recs if r["ua"]]
    return {"stats": st, "first": min(ts).isoformat() if ts else None, "last": max(ts).isoformat() if ts else None,
            "by_class": dict(sorted(cls.items())), "top_ips": top(ips, "ip", 5), "top_404_paths": top(n404, "path", 5),
            "bot_share_percent": round(100 * sum(1 for r in uas if BOT.search(r["ua"])) / len(uas), 1) if uas else None}


if __name__ == "__main__":
    s.run()
