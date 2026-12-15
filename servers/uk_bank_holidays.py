#!/usr/bin/env python3
"""MCP server: UK bank holidays and working-day counts from the official gov.uk data."""
import datetime as dt, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _http

# Data: official GOV.UK feed (date checked 2026-12-15). The feed covers a limited range of years (roughly the previous
# year to the next year or two); dates outside it are reported as unknown, never guessed.
# Limits: working days = Monday to Friday minus bank holidays in the chosen division. Does not know company closures,
# local/regional holidays, one-off royal events not yet in the feed, or Scottish local holidays.
URL = "https://www.gov.uk/bank-holidays.json"
DIVISIONS = ("england-and-wales", "scotland", "northern-ireland")
NOTE = "Check the official source (https://www.gov.uk/bank-holidays) for confirmed dates."
_cache = {}

s = Server("uk-bank-holidays", "0.1.0")


def pdate(v, name="date"):
    try:
        return dt.date.fromisoformat(str(v).strip())
    except Exception:
        raise ValueError(f"{name} must be an ISO date like 2026-12-25, got {v!r}")


def pdiv(v):
    v = str(v or "england-and-wales").strip().lower().replace(" ", "-").replace("_", "-")
    if v not in DIVISIONS:
        raise ValueError(f"division must be one of {', '.join(DIVISIONS)}")
    return v


def parse(raw, division):
    """Return sorted list of {date,title,notes} for a division from the gov.uk JSON structure."""
    try:
        events = raw[division]["events"]
    except (KeyError, TypeError):
        raise ValueError(f"unexpected data shape: no events for {division}")
    out = []
    for e in events:
        try:
            out.append({"date": dt.date.fromisoformat(e["date"]).isoformat(), "title": str(e.get("title", "")), "notes": str(e.get("notes", ""))})
        except Exception:
            continue  # skip malformed entries rather than fail the whole feed
    out.sort(key=lambda x: x["date"])
    return out


def coverage(events):
    return (events[0]["date"], events[-1]["date"]) if events else (None, None)


def load():
    if "data" not in _cache or _cache["at"] < dt.datetime.now().timestamp() - 6 * 3600:
        _cache["data"], _cache["at"] = _http.get_json(URL), dt.datetime.now().timestamp()
    return _cache["data"]


def events_for(division, raw=None):
    return parse(raw if raw is not None else load(), pdiv(division))


def in_range(d, events):
    lo, hi = coverage(events)
    return lo is not None and lo[:4] <= str(d.year) <= hi[:4]


def check_holiday(d, events):
    hit = [e for e in events if e["date"] == d.isoformat()]
    res = {"date": d.isoformat(), "weekday": d.strftime("%A"), "is_bank_holiday": bool(hit)}
    if hit:
        res["title"] = hit[0]["title"]
    if not in_range(d, events):
        res["warning"] = f"Date is outside the years covered by the feed {coverage(events)}; the answer may be wrong."
    return res


def next_holiday(from_date, events):
    for e in events:
        if e["date"] >= from_date.isoformat():
            return e
    return None


def working_days(start, end, events, include_end=False):
    if end < start:
        raise ValueError("end must not be before start")
    hol = {e["date"] for e in events}
    n, d = 0, start
    last = end if include_end else end - dt.timedelta(days=1)
    while d <= last:
        if d.weekday() < 5 and d.isoformat() not in hol:
            n += 1
        d += dt.timedelta(days=1)
    return n


@s.tool("bank_holidays", "List bank holidays for a division, optionally for one year.",
        {"division": {"type": "string", "enum": list(DIVISIONS)}, "year": {"type": "integer"}}, [])
def bank_holidays(division="england-and-wales", year=None):
    ev = events_for(division)
    if year is not None:
        if isinstance(year, bool) or not isinstance(year, int):
            raise ValueError("year must be a whole number")
        ev = [e for e in ev if e["date"].startswith(f"{year:04d}-")]
    return {"division": pdiv(division), "year": year, "count": len(ev), "holidays": ev[:60], "feed_covers": coverage(events_for(division)), "source": URL, "note": NOTE}


@s.tool("is_bank_holiday", "Is the date a bank holiday in the division?", {"date": {"type": "string"}, "division": {"type": "string", "enum": list(DIVISIONS)}}, ["date"])
def is_bank_holiday(date, division="england-and-wales"):
    return {**check_holiday(pdate(date), events_for(division)), "division": pdiv(division), "note": NOTE}


@s.tool("next_bank_holiday", "The next bank holiday on or after from_date (default today).", {"division": {"type": "string", "enum": list(DIVISIONS)}, "from_date": {"type": "string"}}, [])
def next_bank_holiday(division="england-and-wales", from_date=None):
    f = pdate(from_date, "from_date") if from_date else dt.date.today()
    ev = events_for(division)
    n = next_holiday(f, ev)
    if not n:
        return {"found": False, "reason": f"no later holiday in the feed (covers {coverage(ev)})", "note": NOTE}
    return {"found": True, **n, "days_away": (dt.date.fromisoformat(n["date"]) - f).days, "division": pdiv(division), "note": NOTE}


@s.tool("working_days_between", "Count Monday-Friday days excluding bank holidays from start up to (not including) end; set include_end to count end too.",
        {"start": {"type": "string"}, "end": {"type": "string"}, "division": {"type": "string", "enum": list(DIVISIONS)}, "include_end": {"type": "boolean"}}, ["start", "end"])
def working_days_between(start, end, division="england-and-wales", include_end=False):
    a, b, ev = pdate(start, "start"), pdate(end, "end"), events_for(division)
    if (b - a).days > 3660:
        raise ValueError("range too long (limit 10 years)")
    res = {"start": a.isoformat(), "end": b.isoformat(), "include_end": bool(include_end), "working_days": working_days(a, b, ev, bool(include_end)), "division": pdiv(division)}
    lo, hi = coverage(ev)
    if lo is None or a.year < int(lo[:4]) or b.year > int(hi[:4]):
        res["warning"] = f"Range extends beyond the years covered by the feed ({lo} to {hi}); holidays there are not counted."
    res["note"] = NOTE
    return res


if __name__ == "__main__":
    s.run()
