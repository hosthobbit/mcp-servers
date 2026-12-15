#!/usr/bin/env python3
"""MCP server: validate and explain 5-field cron expressions, list next run times, spot never-running schedules, compare overlap."""
# Limits: standard 5-field Vixie-style cron (minute hour day-of-month month day-of-week) plus @yearly/@annually/@monthly/
# @weekly/@daily/@midnight/@hourly. Names (JAN, MON) and lists/ranges/steps work. NOT supported: seconds or year fields,
# Quartz extras (? L W #), @reboot, systemd OnCalendar, per-user CRON_TZ lines. Day-of-month and day-of-week both
# restricted => runs when EITHER matches (classic cron rule). Timezones use zoneinfo (needs system tzdata for non-UTC).
# DST: wall times that do not exist (spring gap) are skipped; repeated wall times (autumn) run once, first occurrence.
# Real cron daemons differ at DST edges, so treat times near a clock change as approximate. Search horizon is 8 years.
import bisect, os, re, sys
from datetime import date, datetime, timedelta, timezone
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server

s = Server("cron-explain", "0.1.0")
UTC = timezone.utc
ALIASES = {"@yearly": "0 0 1 1 *", "@annually": "0 0 1 1 *", "@monthly": "0 0 1 * *", "@weekly": "0 0 * * 0",
           "@daily": "0 0 * * *", "@midnight": "0 0 * * *", "@hourly": "0 * * * *"}
MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"]
DOWS = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"]
MONTH_NAMES = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"]
DOW_NAMES = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"]
HORIZON_DAYS = 366 * 8
MAX_RUNS_PER_SIDE = 50000
_DAYS_IN_MONTH = {1: 31, 2: 29, 3: 31, 4: 30, 5: 31, 6: 30, 7: 31, 8: 31, 9: 30, 10: 31, 11: 30, 12: 31}  # Feb 29 allowed (leap)


def _conv(tok, names, lo, hi, label):
    t = tok.strip().lower()
    if names and t in names:
        return names.index(t) + (1 if label == "month" else 0)
    if not re.fullmatch(r"\d+", t):
        if re.search(r"[?LW#]", tok.upper()) or tok == "?":
            raise ValueError(f"{label}: {tok!r} looks like Quartz syntax (? L W #), which standard 5-field cron does not support")
        raise ValueError(f"{label}: cannot understand {tok!r}")
    return int(t)


def parse_field(raw, lo, hi, label, names=None):
    vals = set()
    if raw == "":
        raise ValueError(f"{label}: empty field")
    for part in raw.split(","):
        if part == "":
            raise ValueError(f"{label}: empty item in list {raw!r}")
        step, has_step = 1, "/" in part
        rng = part
        if has_step:
            rng, st = part.split("/", 1)
            if not re.fullmatch(r"\d+", st) or int(st) < 1:
                raise ValueError(f"{label}: step must be a positive whole number in {part!r}")
            step = int(st)
        if rng == "*":
            a, b = lo, (6 if label == "day-of-week" else hi)
        elif "-" in rng:
            x, y = rng.split("-", 1)
            a, b = _conv(x, names, lo, hi, label), _conv(y, names, lo, hi, label)
        else:
            a = _conv(rng, names, lo, hi, label)
            b = hi if has_step else a
        if not (lo <= a <= hi and lo <= b <= hi):
            raise ValueError(f"{label}: {part!r} is outside the allowed range {lo}-{hi}")
        if a > b:
            raise ValueError(f"{label}: range {part!r} runs backwards")
        vals.update(range(a, b + 1, step))
    if label == "day-of-week":
        vals = {v % 7 for v in vals}
    return sorted(vals)


def parse_cron(expr):
    if not isinstance(expr, str) or not expr.strip():
        raise ValueError("expression must be a non-empty string")
    e = expr.strip()
    if len(e) > 200:
        raise ValueError("expression too long")
    if e.lower() == "@reboot":
        raise ValueError("@reboot runs at startup, not on a schedule")
    if e.startswith("@"):
        if e.lower() not in ALIASES:
            raise ValueError(f"unknown alias {e!r}; known: {', '.join(sorted(ALIASES))}")
        e = ALIASES[e.lower()]
    f = e.split()
    if len(f) != 5:
        raise ValueError(f"expected 5 fields (minute hour day-of-month month day-of-week), got {len(f)}; seconds/year fields are not supported")
    p = {"raw": f, "minute": parse_field(f[0], 0, 59, "minute"), "hour": parse_field(f[1], 0, 23, "hour"),
         "dom": parse_field(f[2], 1, 31, "day-of-month"), "month": parse_field(f[3], 1, 12, "month", MONTHS),
         "dow": parse_field(f[4], 0, 7, "day-of-week", DOWS)}
    p["dom_star"], p["dow_star"] = f[2].startswith("*"), f[4].startswith("*")
    p["normalised"] = " ".join(f)
    return p


def day_matches(p, d):
    if d.month not in p["month"]:
        return False
    dom_ok, dow_ok = d.day in p["dom"], ((d.weekday() + 1) % 7) in p["dow"]
    if not p["dom_star"] and not p["dow_star"]:
        return dom_ok or dow_ok
    return dom_ok and dow_ok


_ANALYSIS_BASE = date(2025, 1, 1)


def analyse(p):
    """Scan 8 fixed years: returns (matching_days, years_with_matches)."""
    n, years = 0, set()
    for i in range(HORIZON_DAYS):
        d = _ANALYSIS_BASE + timedelta(i)
        if day_matches(p, d):
            n += 1
            years.add(d.year)
    return n, years


def never_reason(p):
    if p["dom_star"] or p["dow_star"]:
        bad = [m for m in p["month"] if not any(d <= _DAYS_IN_MONTH[m] for d in p["dom"])]
        if len(bad) == len(p["month"]):
            return (f"day-of-month {','.join(map(str, p['dom']))} never occurs in "
                    f"{', '.join(MONTH_NAMES[m - 1] for m in p['month'])}")
    return "no calendar day matches the day-of-month, month and day-of-week fields together"


# ---------- English ----------
def _join(xs):
    xs = list(xs)
    return xs[0] if len(xs) == 1 else ", ".join(xs[:-1]) + " and " + xs[-1]


def _ord(n):
    return f"{n}{'th' if 10 <= n % 100 <= 20 else {1: 'st', 2: 'nd', 3: 'rd'}.get(n % 10, 'th')}"


def _runs(vals):
    out, cur = [], [vals[0]]
    for v in vals[1:]:
        if v == cur[-1] + 1:
            cur.append(v)
        else:
            out.append(cur)
            cur = [v]
    out.append(cur)
    return out


def _named(vals, labeller, offset=0):
    parts = []
    for r in _runs(vals):
        if len(r) >= 3:
            parts.append(f"{labeller(r[0])} through {labeller(r[-1])}")
        else:
            parts += [labeller(x) for x in r]
    return _join(parts)


def _star_step(raw):
    m = re.fullmatch(r"\*/(\d+)", raw)
    return int(m[1]) if m else None


def explain_text(p):
    mr, hr, dr, mor, wr = p["raw"]
    M, H = p["minute"], p["hour"]
    every_min = mr == "*" or _star_step(mr) == 1
    ms, hs = _star_step(mr), _star_step(hr)
    hours_any = hr == "*"
    if every_min and hours_any:
        time = "Every minute"
    elif len(M) == 1 and len(H) == 1:
        time = f"At {H[0]:02d}:{M[0]:02d}"
    elif len(M) == 1 and 1 < len(H) <= 8 and not hs:
        time = "At " + _join([f"{h:02d}:{M[0]:02d}" for h in H])
    else:
        if every_min:
            mtxt = "Every minute"
        elif ms:
            mtxt = f"Every {ms} minutes"
        elif len(M) == 1:
            mtxt = f"At minute {M[0]}"
        else:
            mtxt = "At minutes " + (_join(map(str, M)) if len(M) <= 12 else f"{M[0]} to {M[-1]} ({len(M)} values)")
        if hours_any:
            htxt = "past every hour" if mtxt.startswith("At") else ""
        elif hs:
            htxt = f"during every {_ord(hs)} hour" if hs > 1 else "during every hour"
        else:
            htxt = "during hour" + ("s " if len(H) > 1 else " ") + (_named(H, str) if len(H) <= 24 else "")
        time = (mtxt + (" " + htxt if htxt else "")).strip()
    dom_txt = dow_txt = mon_txt = None
    if dr != "*":
        d_step = _star_step(dr)
        dom_txt = f"every {d_step} days of the month" if d_step and d_step > 1 else \
                  "on the " + _join([_ord(d) for d in p["dom"]]) + " of the month" if len(p["dom"]) <= 12 else f"on {len(p['dom'])} chosen days of the month"
    if wr != "*":
        dow_txt = "on " + _named(p["dow"], lambda i: DOW_NAMES[i])
    if mor != "*":
        m_step = _star_step(mor)
        mon_txt = f"every {m_step} months" if m_step and m_step > 1 else "in " + _named(p["month"], lambda i: MONTH_NAMES[i - 1])
    bits = [time]
    if dom_txt and dow_txt and not p["dom_star"] and not p["dow_star"]:
        bits.append(f"{dom_txt} or {dow_txt} (cron runs when either one matches)")
    else:
        bits += [x for x in (dom_txt, dow_txt) if x]
    if mon_txt:
        bits.append(mon_txt)
    if not (dom_txt or dow_txt or mon_txt) and not time.startswith("Every") :
        bits.append("every day")
    return ", ".join(bits)


def _warnings(p):
    w = []
    if not p["dom_star"] and not p["dow_star"]:
        w.append("Both day-of-month and day-of-week are restricted: cron runs when EITHER matches, not both.")
    n, years = analyse(p)
    if n == 0:
        w.append("NEVER RUNS: " + never_reason(p) + ".")
    elif len(years) < 8:
        w.append("Only runs in some years (for example 29 February only runs in leap years).")
    if p["dom"] and max(p["dom"]) > 28 and p["dom_star"] is False and p["month"] and len(p["month"]) > 1 and n:
        w.append("Day-of-month above 28 is skipped in shorter months.")
    return w


def _validated(expr):
    p = parse_cron(expr)
    n, _ = analyse(p)
    return p, n == 0


# ---------- run times ----------
def _tz(name):
    if name in (None, "", "UTC", "utc", "Z"):
        return UTC
    try:
        from zoneinfo import ZoneInfo
        return ZoneInfo(name)
    except Exception:
        raise ValueError(f"unknown timezone {name!r} (use an IANA name such as Europe/London; system tzdata may be missing)")


def _from(from_time, tz):
    if from_time in (None, ""):
        return datetime.now(UTC).replace(second=0, microsecond=0)
    try:
        dt = datetime.fromisoformat(str(from_time).strip().replace("Z", "+00:00"))
    except ValueError:
        raise ValueError(f"from_time {from_time!r} is not ISO 8601 (for example 2026-03-01T09:00)")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=tz)
    return dt.astimezone(UTC)


def iter_runs(p, tz, after_utc, max_days=HORIZON_DAYS, until_utc=None):
    """Yield aware datetimes (in tz) strictly after after_utc, ascending."""
    start = after_utc.astimezone(tz).date()
    for i in range(max_days):
        d = start + timedelta(i)
        if not day_matches(p, d):
            continue
        for h in p["hour"]:
            for m in p["minute"]:
                naive = datetime(d.year, d.month, d.day, h, m)
                aware = naive.replace(tzinfo=tz)
                if aware.astimezone(UTC).astimezone(tz).replace(tzinfo=None) != naive:
                    continue  # wall time does not exist (DST gap)
                u = aware.astimezone(UTC)
                if u <= after_utc:
                    continue
                if until_utc and u >= until_utc:
                    return
                yield aware


PROP_EXPR = {"type": "string", "description": "5-field cron or @alias, e.g. '30 9 * * 1-5'"}


@s.tool("validate", "Check a cron expression is valid and say whether it can ever run (e.g. 30 Feb never does).",
        {"expression": PROP_EXPR}, ["expression"])
def validate(expression):
    try:
        p, never = _validated(expression)
    except ValueError as e:
        return {"valid": False, "error": str(e)}
    return {"valid": True, "normalised": p["normalised"], "never_runs": never, "warnings": _warnings(p)}


@s.tool("explain", "Explain a 5-field cron expression (or @alias) in plain English, with warnings (never runs, OR rule, leap years).",
        {"expression": PROP_EXPR}, ["expression"])
def explain(expression):
    p = parse_cron(expression)
    return {"expression": expression.strip(), "normalised": p["normalised"], "explanation": explain_text(p),
            "warnings": _warnings(p), "limits": "Standard 5-field cron only; no seconds, years or Quartz syntax."}


@s.tool("next_runs", "Next n run times (default 5, max 100) in a timezone (IANA name, default UTC) after from_time (ISO 8601, default now). "
                     "DST gap times are skipped; repeated hours run once.",
        {"expression": PROP_EXPR, "n": {"type": "integer"}, "timezone": {"type": "string"}, "from_time": {"type": "string"}}, ["expression"])
def next_runs(expression, n=5, timezone="UTC", from_time=None):
    if not isinstance(n, int) or isinstance(n, bool) or not 1 <= n <= 100:
        raise ValueError("n must be a whole number from 1 to 100")
    p = parse_cron(expression)
    tz = _tz(timezone)
    after = _from(from_time, tz)
    out = []
    for dt in iter_runs(p, tz, after):
        out.append({"local": dt.isoformat(), "utc": dt.astimezone(UTC).isoformat()})
        if len(out) >= n:
            break
    res = {"normalised": p["normalised"], "timezone": str(timezone or "UTC"), "after_utc": after.isoformat(), "runs": out}
    if not out:
        res["note"] = "No run found within 8 years: " + never_reason(p)
    return res


@s.tool("overlap", "Compare two cron expressions over the next N days (1-31): how many runs each has, how many start at the same minute, "
                   "and (if you give typical job durations in minutes) how many runs overlap in time. Examples are capped at 10.",
        {"expression_a": PROP_EXPR, "expression_b": PROP_EXPR, "days": {"type": "integer"}, "timezone": {"type": "string"},
         "from_time": {"type": "string"}, "duration_a_minutes": {"type": "number"}, "duration_b_minutes": {"type": "number"}},
        ["expression_a", "expression_b"])
def overlap(expression_a, expression_b, days=7, timezone="UTC", from_time=None, duration_a_minutes=0, duration_b_minutes=0):
    if not isinstance(days, int) or isinstance(days, bool) or not 1 <= days <= 31:
        raise ValueError("days must be a whole number from 1 to 31")
    for d in (duration_a_minutes, duration_b_minutes):
        if not isinstance(d, (int, float)) or isinstance(d, bool) or d < 0 or d > 100000:
            raise ValueError("durations must be numbers of minutes from 0 to 100000")
    pa, pb = parse_cron(expression_a), parse_cron(expression_b)
    tz = _tz(timezone)
    after = _from(from_time, tz)
    until = after + timedelta(days=days)
    truncated = False
    sides = []
    for p in (pa, pb):
        ts = []
        for dt in iter_runs(p, tz, after, max_days=days + 2, until_utc=until):
            ts.append(int(dt.timestamp()))
            if len(ts) >= MAX_RUNS_PER_SIDE:
                truncated = True
                break
        sides.append(ts)
    a, b = sides
    bset = set(b)
    same = [t for t in a if t in bset]
    da, db = int(duration_a_minutes * 60), int(duration_b_minutes * 60)
    overlapping = []
    if da or db:
        for t in a:
            lo = bisect.bisect_left(b, t - db + 1)
            hi = bisect.bisect_left(b, t + da)
            if t in bset or hi > lo:
                overlapping.append(t)
    fmt = lambda t: datetime.fromtimestamp(t, UTC).astimezone(tz).isoformat()
    res = {"window_days": days, "runs_a": len(a), "runs_b": len(b), "simultaneous_starts": len(same),
           "simultaneous_examples": [fmt(t) for t in same[:10]], "truncated": truncated}
    if da or db:
        res.update(overlapping_runs_of_a=len(overlapping), overlapping_examples=[fmt(t) for t in overlapping[:10]],
                   note="Overlap uses the durations you supplied; real job lengths vary.")
    return res


if __name__ == "__main__":
    s.run()
