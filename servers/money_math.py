#!/usr/bin/env python3
"""MCP server: exact-decimal money maths (bill splitting, percentages, margin, compound interest, loan payments, GBP formatting, rounding)."""
import os, sys
from decimal import Decimal, ROUND_HALF_EVEN, ROUND_HALF_UP, InvalidOperation, localcontext
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server

# Limits: Decimal arithmetic, no floats. Not financial advice. Interest rates are NOMINAL annual rates compounded per
# period (not APR/AER); loan payments assume equal monthly instalments with interest accrued monthly; no fees, no
# variable rates, no overpayments. Numbers above 1e12 are rejected. Check lender figures against official documents.
PENNY = Decimal("0.01")
MAX_PERIODS = 12000     # compounding periods or loan months
MAX_SCHEDULE_ROWS = 120
NOTE = "Illustrative calculation only; check the official or lender figures."

s = Server("money-math", "0.1.0")


def dec(v, name="value", lo=None, hi=None):
    if isinstance(v, bool) or v is None:
        raise ValueError(f"{name} must be a number")
    try:
        d = Decimal(str(v).replace(",", "").replace("£", "").strip())
    except (InvalidOperation, ValueError):
        raise ValueError(f"{name} must be a number, got {v!r}")
    if not d.is_finite() or abs(d) > Decimal("1e12"):
        raise ValueError(f"{name} must be a finite number below 1e12")
    if lo is not None and d < lo:
        raise ValueError(f"{name} must be at least {lo}")
    if hi is not None and d > hi:
        raise ValueError(f"{name} must be at most {hi}")
    return d


def pint(v, name, lo, hi):
    d = dec(v, name)
    if d != d.to_integral_value() or not lo <= d <= hi:
        raise ValueError(f"{name} must be a whole number from {lo} to {hi}")
    return int(d)


def q(d, mode=ROUND_HALF_UP, places=2):
    return d.quantize(Decimal(1).scaleb(-places), rounding=mode)


def st(d):
    return str(q(d))


def split_bill_calc(total, people, tip_percent=0):
    t = q(dec(total, "total", Decimal(0)))
    n = pint(people, "people", 1, 1000)
    tip = q(t * dec(tip_percent, "tip_percent", Decimal(0), Decimal(1000)) / 100)
    grand = t + tip
    pennies = int(grand * 100)
    base, rem = divmod(pennies, n)
    shares = [Decimal(base + (1 if i < rem else 0)) / 100 for i in range(n)]
    return {"total": st(t), "tip": st(tip), "total_with_tip": st(grand), "people": n, "share_each_rounded_down": st(Decimal(base) / 100),
            "people_paying_one_penny_more": rem, "shares": [st(x) for x in shares[:50]], "shares_truncated": n > 50,
            "note": "Shares add up exactly to the total; the first few people pay a penny more when it does not divide evenly."}


def pct_change(old, new):
    o, n = dec(old, "old"), dec(new, "new")
    if o == 0:
        raise ValueError("old must not be zero (percentage change from zero is undefined)")
    ch = n - o
    return {"old": str(o), "new": str(n), "change": str(ch), "percent_change": format(q(ch / abs(o) * 100, places=4).normalize(), "f") if ch else "0",
            "direction": "increase" if ch > 0 else "decrease" if ch < 0 else "no change",
            "note": "Percentage is relative to the absolute value of the old figure."}


def margin_markup(cost=None, price=None, margin_percent=None, markup_percent=None):
    given = {k: v for k, v in dict(cost=cost, price=price, margin_percent=margin_percent, markup_percent=markup_percent).items() if v is not None}
    if len(given) != 2 or set(given) not in ({"cost", "price"}, {"cost", "markup_percent"}, {"price", "margin_percent"}):
        raise ValueError("give exactly one of these pairs: cost+price, cost+markup_percent, or price+margin_percent")
    h = Decimal(100)
    if "cost" in given and "price" in given:
        c, p = dec(cost, "cost", Decimal(0)), dec(price, "price", Decimal(0))
    elif "cost" in given:
        c = dec(cost, "cost", Decimal(0)); p = c * (1 + dec(markup_percent, "markup_percent", Decimal(-100)) / h)
    else:
        p = dec(price, "price", Decimal(0)); m = dec(margin_percent, "margin_percent", None, Decimal("99.99"))
        c = p * (1 - m / h)
    prof = p - c
    return {"cost": st(c), "price": st(p), "profit": st(prof), "margin_percent": str(q(prof / p * h, places=2)) if p else None,
            "markup_percent": str(q(prof / c * h, places=2)) if c else None,
            "note": "Margin is profit as a share of price; markup is profit as a share of cost. They are not the same."}


def compound(principal, rate, years, per_year=12, contribution=0):
    p = dec(principal, "principal", Decimal(0))
    r = dec(rate, "annual_rate_percent", Decimal(-100), Decimal(1000)) / 100
    y = dec(years, "years", Decimal(0), Decimal(100))
    n = pint(per_year, "compounds_per_year", 1, 366)
    c = dec(contribution, "contribution_per_period", Decimal(0))
    periods = y * n
    if periods != periods.to_integral_value():
        raise ValueError("years x compounds_per_year must be a whole number of periods")
    periods = int(periods)
    if periods > MAX_PERIODS:
        raise ValueError(f"too many periods (limit {MAX_PERIODS})")
    bal, put, yearly = p, p, []
    with localcontext() as ctx:
        ctx.prec = 40
        for i in range(1, periods + 1):
            bal = bal * (1 + r / n) + c
            put += c
            if i % n == 0 and len(yearly) < 100:
                yearly.append({"year": i // n, "balance": st(bal)})
    return {"final_balance": st(bal), "total_paid_in": st(put), "interest_earned": st(bal - put), "periods": periods, "by_year": yearly,
            "assumptions": "Nominal annual rate divided by compounds_per_year; contributions added at the END of each period; no tax, fees or inflation.", "note": NOTE}


def loan(principal, rate, years=None, months=None, max_rows=12):
    p = dec(principal, "principal", Decimal("0.01"))
    r = dec(rate, "annual_rate_percent", Decimal(0), Decimal(1000)) / 100 / 12
    if (years is None) == (months is None):
        raise ValueError("give exactly one of years or months")
    n = pint(months, "months", 1, MAX_PERIODS) if months is not None else None
    if n is None:
        yy = dec(years, "years", Decimal("0.0833"), Decimal(100)) * 12
        if yy != yy.to_integral_value():
            raise ValueError("years must give a whole number of months")
        n = int(yy)
        if n < 1 or n > MAX_PERIODS:
            raise ValueError(f"term must be 1 to {MAX_PERIODS} months")
    rows_wanted = pint(max_rows, "max_rows", 0, MAX_SCHEDULE_ROWS)
    with localcontext() as ctx:
        ctx.prec = 40
        pay = q(p / n if r == 0 else p * r / (1 - (1 + r) ** -n))
        bal, tot_int, tot_paid, rows = p, Decimal(0), Decimal(0), []
        for i in range(1, n + 1):
            interest = q(bal * r)
            pm = pay if i < n else bal + interest   # last payment clears the balance
            princ = pm - interest
            bal -= princ
            tot_int += interest; tot_paid += pm
            if i <= rows_wanted:
                rows.append({"month": i, "payment": st(pm), "interest": st(interest), "principal": st(princ), "balance": st(bal)})
    return {"monthly_payment": st(pay), "final_payment": st(pm), "months": n, "total_paid": st(tot_paid), "total_interest": st(tot_int),
            "schedule": rows, "schedule_truncated": n > rows_wanted,
            "assumptions": "Nominal annual rate / 12, equal instalments, interest rounded to the penny each month, last payment adjusted; no fees or overpayments. Not an APR.", "note": NOTE}


def gbp(value, symbol=True):
    d = q(dec(value, "value"))
    body = f"{abs(d):,.2f}"
    return ("-" if d < 0 else "") + ("£" if symbol else "") + body


MODES = {"half_up": ROUND_HALF_UP, "bankers": ROUND_HALF_EVEN}


@s.tool("split_bill", "Split a bill (with optional tip %) between people so the shares add up exactly to the penny.",
        {"total": {"type": ["number", "string"]}, "people": {"type": "integer"}, "tip_percent": {"type": ["number", "string"]}}, ["total", "people"])
def split_bill(total, people, tip_percent=0):
    return split_bill_calc(total, people, tip_percent)


@s.tool("percent_change", "Percentage change from old to new.", {"old": {"type": ["number", "string"]}, "new": {"type": ["number", "string"]}}, ["old", "new"])
def percent_change(old, new):
    return pct_change(old, new)


@s.tool("margin_markup", "Margin and markup. Give exactly one pair: cost+price, cost+markup_percent, or price+margin_percent.",
        {k: {"type": ["number", "string"]} for k in ("cost", "price", "margin_percent", "markup_percent")}, [])
def margin_markup_tool(cost=None, price=None, margin_percent=None, markup_percent=None):
    return margin_markup(cost, price, margin_percent, markup_percent)


@s.tool("compound_interest", "Compound growth with optional regular contributions (end of each period). Nominal rate.",
        {"principal": {"type": ["number", "string"]}, "annual_rate_percent": {"type": ["number", "string"]}, "years": {"type": ["number", "string"]},
         "compounds_per_year": {"type": "integer", "description": "default 12"}, "contribution_per_period": {"type": ["number", "string"]}}, ["principal", "annual_rate_percent", "years"])
def compound_interest(principal, annual_rate_percent, years, compounds_per_year=12, contribution_per_period=0):
    return compound(principal, annual_rate_percent, years, compounds_per_year, contribution_per_period)


@s.tool("loan_payment", "Monthly payment, totals and a capped amortisation schedule (max 120 rows shown). Give years OR months.",
        {"principal": {"type": ["number", "string"]}, "annual_rate_percent": {"type": ["number", "string"]}, "years": {"type": ["number", "string"]},
         "months": {"type": "integer"}, "max_rows": {"type": "integer", "description": "schedule rows to show, 0-120, default 12"}}, ["principal", "annual_rate_percent"])
def loan_payment(principal, annual_rate_percent, years=None, months=None, max_rows=12):
    return loan(principal, annual_rate_percent, years, months, max_rows)


@s.tool("format_gbp", "Format a number as pounds, e.g. £1,234.50 (rounded half-up to the penny).", {"value": {"type": ["number", "string"]}, "symbol": {"type": "boolean"}}, ["value"])
def format_gbp(value, symbol=True):
    return gbp(value, symbol)


@s.tool("round_money", "Round to places (default 2) using half_up or bankers (half-even) rounding.",
        {"value": {"type": ["number", "string"]}, "mode": {"type": "string", "enum": ["half_up", "bankers"]}, "places": {"type": "integer"}}, ["value"])
def round_money(value, mode="half_up", places=2):
    if mode not in MODES:
        raise ValueError("mode must be half_up or bankers")
    pl = pint(places, "places", 0, 8)
    return {"input": str(dec(value, "value")), "mode": mode, "result": str(q(dec(value, "value"), MODES[mode], pl))}


if __name__ == "__main__":
    s.run()
