#!/usr/bin/env python3
"""MCP server: UK tax-year dates, Self Assessment deadlines and Universal Credit assessment periods (offline)."""
import calendar, datetime as dt, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server

# Limits: pure date arithmetic, no network. Rules are long-standing but can change: ALWAYS check the official source.
# Ignores weekends/bank holidays moving a due date (HMRC deadlines are fixed dates), ignores penalties and special cases
# (for example late registration, trusts, partnerships, non-UK residents).

# Tax year runs 6 April to 5 April. Source: https://www.gov.uk/self-assessment-tax-returns/deadlines (from memory, NOT re-fetched 2026-12-15; verify on gov.uk).
TAX_YEAR_START = (4, 6)
# Self Assessment deadlines for the tax year ENDING in year Y. Source: same page, plus https://www.gov.uk/understand-self-assessment-bill/payments-on-account
SA_REGISTER = (10, 5)      # 5 October Y: register for Self Assessment if new
SA_PAPER = (10, 31)        # 31 October Y: paper return
SA_ONLINE = (1, 31)        # 31 January Y+1: online return and balancing payment
POA_1 = (1, 31)            # 31 January Y: first payment on account (for the year ending Y)
POA_2 = (7, 31)            # 31 July Y: second payment on account
# UC assessment periods: monthly, start day chosen by first claim date. Source: https://www.gov.uk/universal-credit/how-its-paid (date checked 2026-12-15).
# ASSUMPTION: if the start day does not exist in a month (29-31), the period starts on that month's last day. Confirm in your UC journal.
SOURCE_NOTE = "Check the official source (gov.uk) before relying on any date."

s = Server("uk-tax-dates", "0.1.0")


def pdate(v, name="date"):
    if isinstance(v, dt.date):
        return v
    try:
        return dt.date.fromisoformat(str(v).strip())
    except Exception:
        raise ValueError(f"{name} must be an ISO date like 2026-04-06, got {v!r}")


def pyear(v, name="year"):
    if isinstance(v, bool) or not isinstance(v, (int, float, str)):
        raise ValueError(f"{name} must be a whole year")
    try:
        f = float(str(v).strip())
        y = int(f) if f == int(f) else None
    except (ValueError, OverflowError):
        y = None
    if y is None or not 1901 <= y <= 9998:
        raise ValueError(f"{name} must be a whole year between 1901 and 9998")
    return y


def label(start_year):
    return f"{start_year}-{(start_year + 1) % 100:02d}"


def tax_year_info(start_year):
    return {"tax_year": label(start_year), "start": dt.date(start_year, *TAX_YEAR_START).isoformat(),
            "end": dt.date(start_year + 1, *TAX_YEAR_START).replace(day=5).isoformat(), "end_year": start_year + 1}


def tax_year_start_for(d):
    return d.year if (d.month, d.day) >= TAX_YEAR_START else d.year - 1


def clamp_day(y, m, day):
    return dt.date(y, m, min(day, calendar.monthrange(y, m)[1]))


def shift_month(y, m, n):
    t = y * 12 + (m - 1) + n
    return t // 12, t % 12 + 1


def uc_period(d, start_day=8):
    """Return (start, end) of the monthly period containing d. End is the day before the next start."""
    if isinstance(start_day, bool) or not isinstance(start_day, int) or not 1 <= start_day <= 31:
        raise ValueError("start_day must be a whole number from 1 to 31")
    st = clamp_day(d.year, d.month, start_day)
    if d < st:
        py, pm = shift_month(d.year, d.month, -1)
        st = clamp_day(py, pm, start_day)
    ny, nm = shift_month(st.year, st.month, 1)
    return st, clamp_day(ny, nm, start_day) - dt.timedelta(days=1)


@s.tool("tax_year_for", "Which UK tax year (6 April to 5 April) an ISO date falls in.", {"date": {"type": "string", "description": "YYYY-MM-DD"}}, ["date"])
def tax_year_for(date):
    d = pdate(date)
    return {**tax_year_info(tax_year_start_for(d)), "date": d.isoformat(), "note": SOURCE_NOTE}


@s.tool("tax_year_dates", "Start and end dates of the UK tax year that STARTS in the given year (2025 gives 2025-26).", {"start_year": {"type": "integer"}}, ["start_year"])
def tax_year_dates(start_year):
    return {**tax_year_info(pyear(start_year, "start_year")), "note": SOURCE_NOTE}


@s.tool("self_assessment_deadlines", "Self Assessment key dates for the tax year ENDING in the given year (2026 means 2025-26). Optional as_of date for days remaining.",
        {"tax_year_end_year": {"type": "integer"}, "as_of": {"type": "string", "description": "YYYY-MM-DD, default today"}}, ["tax_year_end_year"])
def self_assessment_deadlines(tax_year_end_year, as_of=None):
    y = pyear(tax_year_end_year, "tax_year_end_year")
    today = pdate(as_of, "as_of") if as_of else dt.date.today()
    items = [("register_for_self_assessment", dt.date(y, *SA_REGISTER), "Register by this date if you have not filed before"),
             ("payment_on_account_1", dt.date(y, *POA_1), "First payment on account for this tax year (if you pay on account)"),
             ("payment_on_account_2", dt.date(y, *POA_2), "Second payment on account"),
             ("paper_return", dt.date(y, *SA_PAPER), "Paper return deadline"),
             ("online_return_and_balancing_payment", dt.date(y + 1, *SA_ONLINE), "Online return deadline and any balancing payment")]
    items.sort(key=lambda x: x[1])
    return {"tax_year": label(y - 1), "deadlines": [{"name": n, "date": d.isoformat(), "days_from_as_of": (d - today).days, "what": w} for n, d, w in items],
            "as_of": today.isoformat(), "source": "https://www.gov.uk/self-assessment-tax-returns/deadlines", "note": SOURCE_NOTE}


@s.tool("uc_assessment_period", "Universal Credit monthly assessment period containing a date (default start day 8), plus the next N periods. Handles short months.",
        {"date": {"type": "string"}, "start_day": {"type": "integer", "description": "1-31, default 8"}, "next_periods": {"type": "integer", "description": "0-24, default 3"}}, ["date"])
def uc_assessment_period(date, start_day=8, next_periods=3):
    d = pdate(date)
    if isinstance(next_periods, bool) or not isinstance(next_periods, int) or not 0 <= next_periods <= 24:
        raise ValueError("next_periods must be a whole number from 0 to 24")
    st, en = uc_period(d, start_day)
    cur = {"start": st.isoformat(), "end": en.isoformat(), "days": (en - st).days + 1}
    nxt, cs = [], en + dt.timedelta(days=1)
    for _ in range(next_periods):
        a, b = uc_period(cs, start_day)
        nxt.append({"start": a.isoformat(), "end": b.isoformat(), "days": (b - a).days + 1})
        cs = b + dt.timedelta(days=1)
    return {"date": d.isoformat(), "start_day": start_day, "current": cur, "next": nxt,
            "assumption": "If the start day does not exist in a month, the period starts on the last day of that month.",
            "source": "https://www.gov.uk/universal-credit/how-its-paid", "note": SOURCE_NOTE}


@s.tool("days_until", "Whole days from today (or from_date) until a date. Negative means it has passed.",
        {"date": {"type": "string"}, "from_date": {"type": "string", "description": "default today"}}, ["date"])
def days_until(date, from_date=None):
    d = pdate(date)
    f = pdate(from_date, "from_date") if from_date else dt.date.today()
    return {"date": d.isoformat(), "weekday": d.strftime("%A"), "from": f.isoformat(), "days": (d - f).days}


if __name__ == "__main__":
    s.run()
