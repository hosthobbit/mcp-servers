#!/usr/bin/env python3
"""MCP server: calendar date arithmetic (add, diff, business days, ISO weeks, quarters, age, countdown) for ISO dates only."""
import calendar, os, re, sys
from datetime import date, timedelta
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server

# Limits: dates are plain calendar dates (no times, no time zones), proleptic Gregorian, years 1-9999, written YYYY-MM-DD only.
# Month arithmetic clamps to month end (31 Jan + 1 month = 28/29 Feb). Business days know weekends and the holiday list YOU pass;
# no built-in public holiday data. 'today' uses the machine's local date.
s = Server("date-math", "0.1.0")
date_ = date  # tool parameters named 'date' shadow the class inside the tool functions
_D = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")
DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]
MAX_SPAN = 150 * 366  # day-by-day loops are capped (about 150 years)


def pd(text, label="date"):
    if not isinstance(text, str) or not _D.match(text.strip()):
        raise ValueError(f"{label} must be an ISO date YYYY-MM-DD, got {text!r}")
    y, m, d = map(int, text.strip().split("-"))
    try:
        return date(y, m, d)
    except ValueError as e:
        raise ValueError(f"{label} {text!r} is not a real calendar date ({e})")


def add_months(d, n):
    """Add n months, clamping to the last day of the target month. Returns (date, clamped_bool)."""
    idx = d.year * 12 + (d.month - 1) + n
    y, m = divmod(idx, 12)
    m += 1
    if not 1 <= y <= 9999:
        raise ValueError("result is outside years 1-9999")
    last = calendar.monthrange(y, m)[1]
    return date(y, m, min(d.day, last)), d.day > last


def shift(d, years=0, months=0, weeks=0, days=0):
    for k, v in (("years", years), ("months", months), ("weeks", weeks), ("days", days)):
        if isinstance(v, bool) or not isinstance(v, int):
            raise ValueError(f"{k} must be a whole number")
        if abs(v) > 200000:
            raise ValueError(f"{k} is too large")
    steps = []
    cur = d
    if years or months:
        cur, clamped = add_months(d, years * 12 + months)
        steps.append(f"{d} {'+' if years * 12 + months >= 0 else '-'} {abs(years * 12 + months)} month(s) = {cur}"
                     + (" (day clamped to the end of the month)" if clamped else ""))
    if weeks or days:
        total = weeks * 7 + days
        try:
            cur = cur + timedelta(days=total)
        except OverflowError:
            raise ValueError("result is outside years 1-9999")
        steps.append(f"then {'+' if total >= 0 else '-'} {abs(total)} day(s) = {cur}")
    return cur, steps


def info(d):
    return {"date": str(d), "weekday": DAYS[d.weekday()]}


def hol_set(holidays):
    if holidays is None:
        return set()
    if not isinstance(holidays, list) or len(holidays) > 2000:
        raise ValueError("holidays must be a list of ISO dates (max 2000)")
    return {pd(h, "holiday") for h in holidays}


def weekend_set(weekend):
    """Weekend as day numbers 0=Mon..6=Sun (default Sat,Sun)."""
    if weekend is None:
        return {5, 6}
    if not isinstance(weekend, list) or any(isinstance(w, bool) or not isinstance(w, int) or not 0 <= w <= 6 for w in weekend):
        raise ValueError("weekend must be a list of numbers 0 (Monday) to 6 (Sunday), e.g. [4,5] for Fri/Sat")
    if len(set(weekend)) >= 7:
        raise ValueError("weekend cannot be every day")
    return set(weekend)


PROPS_SHIFT = {"date": {"type": "string", "description": "YYYY-MM-DD"}, "years": {"type": "integer"}, "months": {"type": "integer"},
               "weeks": {"type": "integer"}, "days": {"type": "integer"}}


@s.tool("add", "Add years/months/weeks/days to an ISO date. Years and months go first (clamped to month end), then weeks and days.", PROPS_SHIFT, ["date"])
def add(date, years=0, months=0, weeks=0, days=0):
    d = pd(date)
    r, steps = shift(d, years, months, weeks, days)
    return {"start": info(d), "result": info(r), "explanation": steps or ["nothing to add"]}


@s.tool("subtract", "Subtract years/months/weeks/days from an ISO date (month-end clamping applies).", PROPS_SHIFT, ["date"])
def subtract(date, years=0, months=0, weeks=0, days=0):
    d = pd(date)
    for v in (years, months, weeks, days):
        if isinstance(v, bool) or not isinstance(v, int):
            raise ValueError("amounts must be whole numbers")
    r, steps = shift(d, -years, -months, -weeks, -days)
    return {"start": info(d), "result": info(r), "explanation": steps or ["nothing to subtract"]}


def calendar_diff(a, b):
    """a <= b. Return (years, months, days) such that a + y years + m months + d days = b (month-end clamping)."""
    months = (b.year - a.year) * 12 + (b.month - a.month)
    cur, _ = add_months(a, months)
    if cur > b:
        months -= 1
        cur, _ = add_months(a, months)
    return months // 12, months % 12, (b - cur).days, months


@s.tool("diff", "Difference between two ISO dates: total days, whole weeks plus days, whole months, and a calendar breakdown "
        "(years, months, days) with an explanation. Negative if end is before start.",
        {"start": {"type": "string"}, "end": {"type": "string"}}, ["start", "end"])
def diff(start, end):
    a, b = pd(start, "start"), pd(end, "end")
    sign = -1 if b < a else 1
    lo, hi = (a, b) if sign == 1 else (b, a)
    total = (hi - lo).days
    y, m, d, tm = calendar_diff(lo, hi)
    wk, wd = divmod(total, 7)
    expl = [f"{lo} to {hi} is {total} day(s) = {wk} week(s) and {wd} day(s).",
            f"Calendar: {lo} + {y} year(s) + {m} month(s) lands on {add_months(lo, tm)[0]}, which is {d} day(s) before {hi}.",
            "Months are whole calendar months (end-of-month dates clamp, so 31 Jan + 1 month = 28/29 Feb)."]
    if sign < 0:
        expl.insert(0, "End is before start, so the values are negative.")
    return {"start": str(a), "end": str(b), "total_days": sign * total, "weeks": sign * wk, "extra_days": sign * wd,
            "whole_months": sign * tm, "years": sign * y, "months": sign * m, "days": sign * d,
            "approx_years_decimal": round(sign * total / 365.2425, 4), "explanation": expl}


def bdays(a, b, hol, wk):
    """Business days in [a, b) with a <= b."""
    if (b - a).days > MAX_SPAN:
        raise ValueError("date range too long (limit about 150 years)")
    n, cur = 0, a
    while cur < b:
        if cur.weekday() not in wk and cur not in hol:
            n += 1
        cur += timedelta(days=1)
    return n


@s.tool("business_days_between", "Count business days from start (included) up to end (excluded). Weekends default to Sat/Sun; "
        "holidays is a list of ISO dates you supply (none are built in). Negative if end is before start.",
        {"start": {"type": "string"}, "end": {"type": "string"}, "holidays": {"type": "array", "items": {"type": "string"}},
         "weekend": {"type": "array", "items": {"type": "integer"}, "description": "0=Mon..6=Sun, default [5,6]"}}, ["start", "end"])
def business_days_between(start, end, holidays=None, weekend=None):
    a, b = pd(start, "start"), pd(end, "end")
    hol, wk = hol_set(holidays), weekend_set(weekend)
    sign = -1 if b < a else 1
    lo, hi = (a, b) if sign == 1 else (b, a)
    n = bdays(lo, hi, hol, wk)
    return {"business_days": sign * n, "calendar_days": (b - a).days, "convention": "start included, end excluded",
            "holidays_applied": len([h for h in hol if lo <= h < hi and h.weekday() not in wk])}


@s.tool("add_business_days", "Move a date forward (or back, if negative) by N business days, skipping weekends and the holidays you list. "
        "Moving 0 returns the date unchanged. Starting on a non-business day, 1 day moves to the next business day.",
        {"date": {"type": "string"}, "business_days": {"type": "integer"}, "holidays": {"type": "array", "items": {"type": "string"}},
         "weekend": {"type": "array", "items": {"type": "integer"}}}, ["date", "business_days"])
def add_business_days(date, business_days, holidays=None, weekend=None):
    d = pd(date)
    if isinstance(business_days, bool) or not isinstance(business_days, int):
        raise ValueError("business_days must be a whole number")
    if abs(business_days) > 40000:
        raise ValueError("business_days is too large (limit 40000)")
    hol, wk = hol_set(holidays), weekend_set(weekend)
    step = 1 if business_days >= 0 else -1
    left, cur = abs(business_days), d
    try:
        while left:
            cur += timedelta(days=step)
            if cur.weekday() not in wk and cur not in hol:
                left -= 1
    except OverflowError:
        raise ValueError("result is outside years 1-9999")
    return {"start": info(d), "result": info(cur), "start_is_business_day": d.weekday() not in wk and d not in hol,
            "calendar_days_moved": (cur - d).days}


@s.tool("weekday", "Day of the week for an ISO date, plus day of year and leap-year facts.", {"date": {"type": "string"}}, ["date"])
def weekday(date):
    d = pd(date)
    return {**info(d), "iso_weekday_number": d.isoweekday(), "is_weekend": d.weekday() >= 5, "day_of_year": d.timetuple().tm_yday,
            "days_in_year": 366 if calendar.isleap(d.year) else 365, "is_leap_year": calendar.isleap(d.year)}


@s.tool("iso_week", "ISO 8601 week number and week-year for a date (weeks start Monday; week 1 contains the first Thursday), with the week's Monday and Sunday.",
        {"date": {"type": "string"}}, ["date"])
def iso_week(date):
    d = pd(date)
    y, w, wd = d.isocalendar()
    mon = d - timedelta(days=wd - 1)
    return {"date": str(d), "iso_year": y, "iso_week": w, "iso_weekday": wd, "label": f"{y}-W{w:02d}-{wd}",
            "week_start_monday": str(mon), "week_end_sunday": str(mon + timedelta(days=6)),
            "note": "The ISO year can differ from the calendar year around 1 January."}


@s.tool("quarter_bounds", "First and last day of the quarter containing a date. fiscal_start_month (1-12, default 1 = calendar year; "
        "e.g. 4 for a financial year starting in April) shifts quarters. Quarters always start on the 1st of a month.",
        {"date": {"type": "string"}, "fiscal_start_month": {"type": "integer"}}, ["date"])
def quarter_bounds(date, fiscal_start_month=1):
    d = pd(date)
    if isinstance(fiscal_start_month, bool) or not isinstance(fiscal_start_month, int) or not 1 <= fiscal_start_month <= 12:
        raise ValueError("fiscal_start_month must be 1-12")
    off = (d.month - fiscal_start_month) % 12
    q = off // 3 + 1
    first_month_off = (q - 1) * 3
    start_idx = d.year * 12 + (d.month - 1) - (off - first_month_off)
    sy, sm = divmod(start_idx, 12)
    start = date_(sy, sm + 1, 1)
    ey, em = divmod(start_idx + 2, 12)
    end = date_(ey, em + 1, calendar.monthrange(ey, em + 1)[1])
    fy_start_year = d.year if d.month >= fiscal_start_month else d.year - 1
    return {"date": str(d), "quarter": q, "start": str(start), "end": str(end), "days_in_quarter": (end - start).days + 1,
            "fiscal_year_starts": f"{fy_start_year}-{fiscal_start_month:02d}-01",
            "note": "Quarter 1 is the three months starting at fiscal_start_month. Check your own fiscal calendar (some use 4-4-5 weeks, which this does not)."}


@s.tool("age", "Age in whole years, months and days on a given date (default today), plus the next birthday. "
        "A 29 February birthday is treated as 28 February in non-leap years (legal conventions vary by country).",
        {"birth_date": {"type": "string"}, "on": {"type": "string", "description": "YYYY-MM-DD, default today"}}, ["birth_date"])
def age(birth_date, on=None):
    b = pd(birth_date, "birth_date")
    t = pd(on, "on") if on else date_.today()
    if t < b:
        raise ValueError("the 'on' date is before the birth date")
    y, m, d, tm = calendar_diff(b, t)
    this_year = add_months(b, (t.year - b.year) * 12)[0]
    nxt = this_year if this_year > t else add_months(b, (t.year - b.year + 1) * 12)[0]
    return {"birth_date": str(b), "on": str(t), "years": y, "months": m, "days": d, "total_days_alive": (t - b).days,
            "birthday_today": this_year == t, "next_birthday": {**info(nxt), "days_until": (nxt - t).days}}


@s.tool("countdown", "Days until (or since) a target date from today or a given date: calendar days, weeks, and business days (weekends only; "
        "optionally your holidays).", {"target": {"type": "string"}, "from_date": {"type": "string", "description": "default today"},
                                       "holidays": {"type": "array", "items": {"type": "string"}}}, ["target"])
def countdown(target, from_date=None, holidays=None):
    t = pd(target, "target")
    f = pd(from_date, "from_date") if from_date else date_.today()
    hol = hol_set(holidays)
    days = (t - f).days
    lo, hi = (f, t) if days >= 0 else (t, f)
    bd = bdays(lo, hi, hol, {5, 6})
    status = "today" if days == 0 else ("in the future" if days > 0 else "in the past")
    wk, wd = divmod(abs(days), 7)
    return {"from": str(f), "target": info(t), "status": status, "calendar_days": days, "weeks_and_days": f"{wk} week(s) {wd} day(s)",
            "business_days": (1 if days >= 0 else -1) * bd, "convention": "business days counted from the start date (included) to the target (excluded)"}


if __name__ == "__main__":
    s.run()
