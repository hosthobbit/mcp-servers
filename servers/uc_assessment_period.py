#!/usr/bin/env python3
"""MCP server: Universal Credit assessment period helper (period for a date, list periods, days left, totals per period); not advice."""
import calendar, os, re, sys
from datetime import date
from decimal import Decimal, InvalidOperation
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server

# Rule used here: an assessment period is one calendar month long and starts on a fixed day of the month (1-31). In a month shorter than
# that day, the period starts on the LAST day of that month (start day 31 -> 28 Feb, 30 Apr). A period ends the day before the next one starts.
# Source: https://www.gov.uk/universal-credit (general guidance; NOT re-fetched when this server was written, so the rule above is
# unverified against the live page). Check the official guidance, because your own start date and special cases (for example how
# a start date moves) are decided by the Department for Work and Pensions, not by this tool.
# Limits: calendar dates only (YYYY-MM-DD, years 1900-2200), no time zones, no payment dates, no earnings or benefit calculations,
# no legal, tax or benefits advice. Amount totals only add the numbers you supply. 'today' uses this machine's local date.
s = Server("uc-assessment-period", "0.1.0")
SOURCE = "https://www.gov.uk/universal-credit (not re-fetched; check the official guidance)"
NOTE = "Not advice. Rule: month-long periods starting on a fixed day, using the month's last day when the month is shorter. " + SOURCE
_D = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")
_M = re.compile(r"^(\d{4})-(\d{2})$")
MAX_LIST, MAX_ENTRIES = 24, 2000


def pd(text, label="date"):
    if not isinstance(text, str) or not _D.match(text.strip()):
        raise ValueError(f"{label} must be an ISO date YYYY-MM-DD, got {text!r}")
    y, m, d = map(int, text.strip().split("-"))
    if not 1900 <= y <= 2200:
        raise ValueError(f"{label} year must be 1900-2200")
    try:
        return date(y, m, d)
    except ValueError as e:
        raise ValueError(f"{label} {text!r} is not a real calendar date ({e})")


def sd(start_day):
    if isinstance(start_day, bool) or not isinstance(start_day, int) or not 1 <= start_day <= 31:
        raise ValueError("start_day must be a whole number from 1 to 31")
    return start_day


def start_in_month(y, m, start_day):
    return date(y, m, min(start_day, calendar.monthrange(y, m)[1]))


def _next_month(y, m):
    return (y + 1, 1) if m == 12 else (y, m + 1)


def _prev_month(y, m):
    return (y - 1, 12) if m == 1 else (y, m - 1)


def period_of(start_day, d):
    """Return (start, end) inclusive of the assessment period containing d."""
    start_day = sd(start_day)
    this = start_in_month(d.year, d.month, start_day)
    if d >= this:
        start, (ny, nm) = this, _next_month(d.year, d.month)
    else:
        py, pm = _prev_month(d.year, d.month)
        start, (ny, nm) = start_in_month(py, pm, start_day), (d.year, d.month)
    nxt = start_in_month(ny, nm, start_day)
    return start, date.fromordinal(nxt.toordinal() - 1)


def _fmt(start, end):
    return {"start": str(start), "end": str(end), "days": (end - start).days + 1}


@s.tool("period_for_date", "Find the Universal Credit assessment period (start and end dates, inclusive) that contains a date, for a given assessment start day "
        "(1-31; in shorter months the period starts on the month's last day). Example: start day 8 and 2026-12-10 gives 2026-12-08 to 2027-01-07. "
        "Not advice; check the official guidance (https://www.gov.uk/universal-credit, not re-fetched).",
        {"start_day": {"type": "integer", "description": "1-31"}, "date": {"type": "string", "description": "YYYY-MM-DD"}}, ["start_day", "date"])
def period_for_date(start_day, date):
    d = pd(date)
    a, b = period_of(start_day, d)
    return {"start_day": start_day, "date": str(d), "period": _fmt(a, b), "note": NOTE}


@s.tool("list_periods", "List consecutive assessment periods, the first being the one that starts in the given month (YYYY-MM), up to 24. Same start-day rule "
        "(last day of the month when shorter). Not advice; check the official guidance (https://www.gov.uk/universal-credit, not re-fetched).",
        {"start_day": {"type": "integer"}, "start_month": {"type": "string", "description": "YYYY-MM"}, "count": {"type": "integer", "description": "1-24, default 12"}},
        ["start_day", "start_month"])
def list_periods(start_day, start_month, count=12):
    sd(start_day)
    if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= MAX_LIST:
        raise ValueError("count must be a whole number from 1 to 24")
    mt = _M.match(start_month.strip()) if isinstance(start_month, str) else None
    if not mt or not (1900 <= int(mt.group(1)) <= 2200 and 1 <= int(mt.group(2)) <= 12):
        raise ValueError("start_month must be YYYY-MM (year 1900-2200)")
    y, m = int(mt.group(1)), int(mt.group(2))
    out = []
    for i in range(count):
        a = start_in_month(y, m, start_day)
        y, m = _next_month(y, m)
        out.append({"number": i + 1, **_fmt(a, date.fromordinal(start_in_month(y, m, start_day).toordinal() - 1))})
    return {"start_day": start_day, "periods": out, "note": NOTE}


@s.tool("days_left", "Days left in the current assessment period for a start day, on today's date (this machine's local date) or a date you supply. "
        "Not advice; check the official guidance (https://www.gov.uk/universal-credit, not re-fetched).",
        {"start_day": {"type": "integer"}, "today": {"type": "string", "description": "YYYY-MM-DD, default this machine's date"}}, ["start_day"])
def days_left(start_day, today=None):
    t = pd(today, "today") if today else date.today()
    a, b = period_of(start_day, t)
    nxt = date.fromordinal(b.toordinal() + 1)
    return {"today": str(t), "period": _fmt(a, b), "day_number_in_period": (t - a).days + 1, "days_left_after_today": (b - t).days,
            "days_left_including_today": (b - t).days + 1, "next_period_starts": str(nxt), "note": NOTE}


def amount(v, i):
    if isinstance(v, bool) or v is None:
        raise ValueError(f"entry {i}: amount must be a number or numeric string")
    try:
        d = Decimal(str(v).strip()) if isinstance(v, (int, float, str)) else None
    except InvalidOperation:
        d = None
    if d is None:
        raise ValueError(f"entry {i}: amount {v!r} is not numeric")
    if not d.is_finite():
        raise ValueError(f"entry {i}: amount must be finite (no NaN or Infinity)")
    if abs(d) > Decimal("1000000000000"):
        raise ValueError(f"entry {i}: amount is too large")
    return d


def _s(d):
    return format(d, "f")


@s.tool("split_by_period", "Total a list of {date, amount, kind?} entries per assessment period using exact decimals. kind is 'income' or 'expense'; "
        "income and expense are kept as separate totals (entries without a kind go in unclassified_total). Amounts you supply are added as given (no sign changes). "
        "Max 2000 entries; non-numeric or non-finite amounts are rejected. Not advice; check the official guidance (https://www.gov.uk/universal-credit, not re-fetched).",
        {"start_day": {"type": "integer"}, "entries": {"type": "array", "items": {"type": "object", "properties": {
            "date": {"type": "string"}, "amount": {"type": ["number", "string"]}, "kind": {"type": "string", "enum": ["income", "expense"]}},
            "required": ["date", "amount"]}}}, ["start_day", "entries"])
def split_by_period(start_day, entries):
    sd(start_day)
    if not isinstance(entries, list) or not entries or len(entries) > MAX_ENTRIES:
        raise ValueError(f"entries must be a list of 1 to {MAX_ENTRIES} objects")
    buckets = {}
    for i, e in enumerate(entries):
        if not isinstance(e, dict) or "date" not in e or "amount" not in e:
            raise ValueError(f"entry {i}: needs 'date' and 'amount'")
        kind = e.get("kind")
        if kind is not None and kind not in ("income", "expense"):
            raise ValueError(f"entry {i}: kind must be 'income' or 'expense' if given")
        d, amt = pd(e["date"], f"entry {i} date"), amount(e["amount"], i)
        a, b = period_of(start_day, d)
        bk = buckets.setdefault(a, {"end": b, "income": Decimal(0), "expense": Decimal(0), "unclassified": Decimal(0), "count": 0})
        bk[kind or "unclassified"] += amt
        bk["count"] += 1
    tot = {"income": Decimal(0), "expense": Decimal(0), "unclassified": Decimal(0)}
    periods = []
    for a in sorted(buckets):
        bk = buckets[a]
        for k in tot:
            tot[k] += bk[k]
        periods.append({**_fmt(a, bk["end"]), "entries": bk["count"], "income_total": _s(bk["income"]), "expense_total": _s(bk["expense"]),
                        "unclassified_total": _s(bk["unclassified"])})
    return {"start_day": start_day, "entries": len(entries), "periods": periods[:MAX_ENTRIES],
            "overall": {"income_total": _s(tot["income"]), "expense_total": _s(tot["expense"]), "unclassified_total": _s(tot["unclassified"])},
            "note": NOTE + " Totals only add what you supplied; this does not decide what counts as income or an allowable expense."}


if __name__ == "__main__":
    s.run()
