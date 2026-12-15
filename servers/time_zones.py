#!/usr/bin/env python3
"""MCP server: convert times between IANA time zones, find shared working hours, list DST changes (offline, zoneinfo)."""
import os, re, sys
from datetime import datetime, date, time, timedelta, timezone
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server

# Limits: uses the IANA database from the OS (or the `tzdata` pip package). If neither exists, tools say so.
# Local times that do not exist (spring-forward gap) or occur twice (autumn overlap) are flagged, never silently guessed.
# Zone rules come from the installed database, so far-future DST rules are projections and can change by law.
try:
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError, available_timezones
except ImportError:  # pragma: no cover
    ZoneInfo = None

s = Server("time-zones", "0.1.0")
MAX_ZONES = 20
_ISO = re.compile(r"^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.\d{1,6})?)?)?\s*(Z|[+-]\d{2}:?\d{2})?$", re.I)
_HM = re.compile(r"^(\d{1,2}):(\d{2})$")


def zone(name):
    if ZoneInfo is None:
        raise ValueError("zoneinfo is not available in this Python (needs 3.9+)")
    if not isinstance(name, str) or not name.strip():
        raise ValueError("zone must be a non-empty IANA name such as 'Europe/London'")
    name = name.strip()
    try:
        return ZoneInfo(name)
    except ZoneInfoNotFoundError:
        if not available_timezones():
            raise ValueError("no time zone database found: install system tzdata or run 'pip install tzdata'")
        raise ValueError(f"unknown time zone '{name}' (use search_zones to find the right IANA name)")
    except (ValueError, OSError):
        raise ValueError(f"invalid time zone name '{name}'")


def parse_dt(text):
    """Parse ISO 8601 'YYYY-MM-DD[THH:MM[:SS]][Z|+hh:mm]'. Returns (naive_datetime, offset_timedelta_or_None)."""
    if not isinstance(text, str):
        raise ValueError("time must be an ISO 8601 string like 2026-03-29T09:30")
    m = _ISO.match(text.strip())
    if not m:
        raise ValueError(f"cannot parse '{text}': use ISO 8601 such as 2026-03-29T09:30 or 2026-03-29T09:30+01:00")
    y, mo, d, h, mi, sec, off = m.groups()
    try:
        dt = datetime(int(y), int(mo), int(d), int(h or 0), int(mi or 0), int(sec or 0))
    except ValueError as e:
        raise ValueError(f"invalid date/time '{text}': {e}")
    delta = None
    if off:
        if off.upper() == "Z":
            delta = timedelta(0)
        else:
            sign = -1 if off[0] == "-" else 1
            digits = off[1:].replace(":", "")
            oh, om = int(digits[:2]), int(digits[2:])
            if oh > 23 or om > 59:
                raise ValueError(f"invalid UTC offset in '{text}'")
            delta = sign * timedelta(hours=oh, minutes=om)
    return dt, delta


def fmt_off(td):
    mins = int(td.total_seconds() // 60)
    sign = "+" if mins >= 0 else "-"
    mins = abs(mins)
    return f"{sign}{mins // 60:02d}:{mins % 60:02d}"


def show(dt):
    """Describe an aware datetime."""
    return {"local": dt.strftime("%Y-%m-%d %H:%M:%S"), "iso": dt.isoformat(), "zone": getattr(dt.tzinfo, "key", None),
            "abbreviation": dt.tzname(), "utc_offset": fmt_off(dt.utcoffset()), "is_dst": bool(dt.dst()),
            "weekday": dt.strftime("%A")}


def localise(naive, z):
    """Attach zone z to a naive wall-clock time; return (aware_dt, warning_or_None)."""
    first, second = naive.replace(tzinfo=z, fold=0), naive.replace(tzinfo=z, fold=1)
    if first.utcoffset() != second.utcoffset():
        # Either a gap (nonexistent time) or an overlap (ambiguous time).
        back = first.astimezone(timezone.utc).astimezone(z).replace(tzinfo=None)
        if back != naive:
            fixed = first.astimezone(timezone.utc).astimezone(z)
            return fixed, (f"{naive:%Y-%m-%d %H:%M} does not exist in {z.key} (clocks skip forward); "
                           f"interpreted using the offset before the change, which is {fixed:%H:%M} on the wall clock")
        return first, (f"{naive:%Y-%m-%d %H:%M} happens twice in {z.key} (clocks go back); used the first occurrence "
                       f"({fmt_off(first.utcoffset())}), the second is {fmt_off(second.utcoffset())}")
    return first, None


@s.tool("convert", "Convert a wall-clock time from one IANA zone to another (handles DST; flags nonexistent or ambiguous local times). "
        "time is ISO 8601; if it carries an offset or Z, that fixes the instant and from_zone is only used for the echo.",
        {"time": {"type": "string", "description": "e.g. 2026-03-29T09:30"}, "from_zone": {"type": "string"}, "to_zone": {"type": "string"}},
        ["time", "from_zone", "to_zone"])
def convert(time, from_zone, to_zone):
    fz, tz = zone(from_zone), zone(to_zone)
    naive, off = parse_dt(time)
    warn = None
    if off is not None:
        src = naive.replace(tzinfo=timezone(off)).astimezone(fz)
    else:
        src, warn = localise(naive, fz)
    dst = src.astimezone(tz)
    out = {"from": show(src), "to": show(dst), "same_instant_utc": src.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
           "day_difference": (dst.date() - src.date()).days}
    if warn:
        out["warning"] = warn
    return out


@s.tool("now_in", "Current time in several zones. 'at' (ISO instant with Z or offset) can be given instead of the real clock.",
        {"zones": {"type": "array", "items": {"type": "string"}}, "at": {"type": "string"}}, ["zones"])
def now_in(zones, at=None):
    if not isinstance(zones, list) or not zones:
        raise ValueError("zones must be a non-empty list of IANA names")
    if len(zones) > MAX_ZONES:
        raise ValueError(f"at most {MAX_ZONES} zones")
    if at:
        naive, off = parse_dt(at)
        if off is None:
            raise ValueError("'at' must include Z or a UTC offset")
        inst = naive.replace(tzinfo=timezone(off)).astimezone(timezone.utc)
    else:
        inst = datetime.now(timezone.utc)
    return {"utc": inst.strftime("%Y-%m-%dT%H:%M:%SZ"), "times": [{"zone_requested": z, **show(inst.astimezone(zone(z)))} for z in zones]}


def _parse_hm(v, label):
    m = _HM.match(str(v).strip())
    if not m or int(m.group(1)) > 24 or int(m.group(2)) > 59 or (int(m.group(1)) == 24 and int(m.group(2))):
        raise ValueError(f"{label} must be HH:MM (00:00-24:00), got {v!r}")
    return int(m.group(1)) * 60 + int(m.group(2))


@s.tool("meeting_overlap", "Find times when everyone is within working hours on a date. Each participant is a zone name or "
        "{zone, start, end} (HH:MM, default 09:00-17:00; end earlier than start means overnight). 'date' is the calendar day in the FIRST "
        "zone. Returns shared slots in every zone's local time. Does not consider lunch, holidays or weekends.",
        {"participants": {"type": "array", "items": {}}, "date": {"type": "string", "description": "YYYY-MM-DD"},
         "min_minutes": {"type": "integer", "description": "ignore slots shorter than this (default 30)"}},
        ["participants", "date"])
def meeting_overlap(participants, date, min_minutes=30):
    if not isinstance(participants, list) or len(participants) < 2:
        raise ValueError("give at least two participants")
    if len(participants) > MAX_ZONES:
        raise ValueError(f"at most {MAX_ZONES} participants")
    d, off = parse_dt(date)
    if off is not None or re.search(r"\d[T ]\d", str(date)):
        raise ValueError("date must be YYYY-MM-DD only")
    d = d.date()
    people = []
    for p in participants:
        if isinstance(p, str):
            p = {"zone": p}
        if not isinstance(p, dict) or "zone" not in p:
            raise ValueError("each participant is a zone string or an object with 'zone'")
        a, b = _parse_hm(p.get("start", "09:00"), "start"), _parse_hm(p.get("end", "17:00"), "end")
        if a == b:
            raise ValueError("start and end must differ")
        people.append((zone(p["zone"]), a, b))

    def windows(z, a, b):
        out = []
        for k in (-1, 0, 1):
            day = datetime.combine(d + timedelta(days=k), time(0))
            lo = (day + timedelta(minutes=a)).replace(tzinfo=z).astimezone(timezone.utc)
            hi = (day + timedelta(minutes=b if b > a else b + 1440)).replace(tzinfo=z).astimezone(timezone.utc)
            out.append((lo, hi))
        return out

    cur = windows(*people[0])
    for z, a, b in people[1:]:
        nxt = []
        for lo1, hi1 in cur:
            for lo2, hi2 in windows(z, a, b):
                lo, hi = max(lo1, lo2), min(hi1, hi2)
                if lo < hi:
                    nxt.append((lo, hi))
        cur = nxt
    z0 = people[0][0]
    slots = []
    for lo, hi in sorted(cur):
        if lo.astimezone(z0).date() != d or (hi - lo) < timedelta(minutes=max(1, int(min_minutes))):
            continue
        slots.append({"utc": f"{lo:%H:%M}-{hi:%H:%M}Z ({lo:%Y-%m-%d})", "minutes": int((hi - lo).total_seconds() // 60),
                      "local": {z.key: f"{lo.astimezone(z):%Y-%m-%d %H:%M} to {hi.astimezone(z):%Y-%m-%d %H:%M}" for z, _, _ in people}})
    return {"date_in_first_zone": str(d), "first_zone": z0.key, "shared_slots": slots[:50],
            "note": "No shared working time on this date." if not slots else "Check public holidays and weekends separately."}


_zone = zone  # tools below have a parameter called "zone" that shadows the helper


@s.tool("dst_transitions", "List the daylight-saving (UTC offset) changes for a zone in a year, with exact instants and wall-clock before/after.",
        {"zone": {"type": "string"}, "year": {"type": "integer"}}, ["zone", "year"])
def dst_transitions(zone: str, year: int):
    z = _zone(zone)
    if isinstance(year, bool) or not isinstance(year, int) or not 1901 <= year <= 2100:
        raise ValueError("year must be an integer from 1901 to 2100")
    off = lambda t: datetime.fromtimestamp(t, timezone.utc).astimezone(z).utcoffset()
    start = int(datetime(year, 1, 1, tzinfo=timezone.utc).timestamp())
    end = int(datetime(year + 1, 1, 1, tzinfo=timezone.utc).timestamp())
    found = []
    t = start
    while t < end:
        nt = min(t + 86400, end)
        if off(t) != off(nt):
            lo, hi = t, nt  # bisect to the second
            while hi - lo > 1:
                mid = (lo + hi) // 2
                lo, hi = (mid, hi) if off(mid) == off(t) else (lo, mid)
            before, after = datetime.fromtimestamp(hi - 1, timezone.utc).astimezone(z), datetime.fromtimestamp(hi, timezone.utc).astimezone(z)
            delta = after.utcoffset() - before.utcoffset()
            found.append({"utc": datetime.fromtimestamp(hi, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                          "local_before": before.strftime("%Y-%m-%d %H:%M:%S") + " " + (before.tzname() or ""),
                          "local_after": after.strftime("%Y-%m-%d %H:%M:%S") + " " + (after.tzname() or ""),
                          "offset_before": fmt_off(before.utcoffset()), "offset_after": fmt_off(after.utcoffset()),
                          "change_minutes": int(delta.total_seconds() // 60),
                          "direction": "clocks go forward" if delta > timedelta(0) else "clocks go back"})
        t = nt
    return {"zone": z.key, "year": year, "transitions": found,
            "note": "No offset changes in this year." if not found else "Rules for future years are projections from the installed tz database."}


@s.tool("search_zones", "Find IANA zone names containing some text (case-insensitive, spaces match underscores), e.g. 'new york' or 'kolkata'.",
        {"text": {"type": "string"}, "limit": {"type": "integer"}}, ["text"])
def search_zones(text, limit=50):
    if ZoneInfo is None:
        raise ValueError("zoneinfo is not available in this Python (needs 3.9+)")
    names = available_timezones()
    if not names:
        raise ValueError("no time zone database found: install system tzdata or run 'pip install tzdata'")
    q = str(text).strip().lower().replace(" ", "_")
    if not q:
        raise ValueError("text must not be empty")
    limit = max(1, min(int(limit), 200))
    hits = sorted(n for n in names if q in n.lower())
    return {"query": text, "count": len(hits), "zones": hits[:limit], "truncated": len(hits) > limit}


if __name__ == "__main__":
    s.run()
