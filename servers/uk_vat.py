#!/usr/bin/env python3
"""MCP server: UK VAT arithmetic with exact decimals (add, remove, multi-rate breakdown, rates, registration threshold check)."""
import os, sys
from decimal import Decimal, ROUND_HALF_UP, InvalidOperation
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server

# Limits: arithmetic only. Not tax advice. No flat-rate scheme, partial exemption, margin schemes, reverse charge, or
# the deregistration threshold. Rounding is half-up to the penny; HMRC lets you round per line or per rate group: this
# server rounds per rate group in vat_breakdown. ALWAYS check the official source.

# Rates. Source: https://www.gov.uk/vat-rates (from memory, NOT re-fetched 2026-12-15; verify on gov.uk).
RATES = {"standard": Decimal("20"), "reduced": Decimal("5"), "zero": Decimal("0")}
# FLAGGED DEFAULT: VAT registration threshold (taxable turnover over any rolling 12 months), 90000 GBP since 1 April 2024.
# Source: https://www.gov.uk/vat-registration/when-to-register (web search 2026-12-15 confirmed 90,000 from 1 Apr 2024 via VAT Notice 700/1 supplement; could not confirm no later change). It changes: pass `threshold` explicitly.
DEFAULT_REGISTRATION_THRESHOLD = Decimal("90000")
PENNY = Decimal("0.01")
MAX_LINES = 500
NOTE = "Check the official source (gov.uk/vat-rates) before using these figures."

s = Server("uk-vat", "0.1.0")


def dec(v, name="value", allow_negative=True):
    if isinstance(v, bool) or v is None:
        raise ValueError(f"{name} must be a number")
    try:
        d = Decimal(str(v).replace(",", "").replace("£", "").strip())
    except (InvalidOperation, ValueError):
        raise ValueError(f"{name} must be a number, got {v!r}")
    if not d.is_finite():
        raise ValueError(f"{name} must be a finite number")
    if not allow_negative and d < 0:
        raise ValueError(f"{name} must not be negative")
    if abs(d) > Decimal("1e12"):
        raise ValueError(f"{name} is too large")
    return d


def money(d):
    return d.quantize(PENNY, rounding=ROUND_HALF_UP)


def fmt(d):
    return str(money(d))


def rate_of(v):
    if isinstance(v, str) and v.strip().lower() in RATES:
        return RATES[v.strip().lower()]
    r = dec(v, "rate", allow_negative=False)
    if r > 100:
        raise ValueError("rate must be a percentage between 0 and 100")
    return r


def add(net, rate):
    n, r = money(dec(net, "net")), rate_of(rate)
    vat = money(n * r / 100)
    return {"net": fmt(n), "vat": fmt(vat), "gross": fmt(n + vat), "rate_percent": str(r)}


def remove(gross, rate):
    g, r = money(dec(gross, "gross")), rate_of(rate)
    net = money(g * 100 / (100 + r))
    return {"net": fmt(net), "vat": fmt(g - net), "gross": fmt(g), "rate_percent": str(r)}


def breakdown(items):
    if not isinstance(items, list) or not items:
        raise ValueError("items must be a non-empty list")
    if len(items) > MAX_LINES:
        raise ValueError(f"too many items (limit {MAX_LINES})")
    groups = {}
    for i, it in enumerate(items):
        if not isinstance(it, dict):
            raise ValueError(f"item {i} must be an object")
        if ("net" in it) == ("gross" in it):
            raise ValueError(f"item {i} needs exactly one of net or gross")
        r = rate_of(it.get("rate", "standard"))
        g = groups.setdefault(r, {"net_in": Decimal(0), "gross_in": Decimal(0), "lines": 0})
        g["lines"] += 1
        if "net" in it:
            g["net_in"] += dec(it["net"], f"item {i} net")
        else:
            g["gross_in"] += dec(it["gross"], f"item {i} gross")
    rows, tn, tv = [], Decimal(0), Decimal(0)
    for r in sorted(groups, reverse=True):
        g = groups[r]
        n1 = money(g["net_in"]); v1 = money(n1 * r / 100)
        g2 = money(g["gross_in"]); n2 = money(g2 * 100 / (100 + r)); v2 = g2 - n2
        net, vat = n1 + n2, v1 + v2
        tn, tv = tn + net, tv + vat
        rows.append({"rate_percent": str(r), "lines": g["lines"], "net": fmt(net), "vat": fmt(vat), "gross": fmt(net + vat)})
    return {"by_rate": rows, "total_net": fmt(tn), "total_vat": fmt(tv), "total_gross": fmt(tn + tv),
            "method": "VAT rounded half-up per rate group, not per line.", "note": NOTE}


def threshold_check(turnovers, threshold=None):
    if not isinstance(turnovers, list) or len(turnovers) != 12:
        raise ValueError("turnovers must be a list of exactly 12 monthly figures (oldest first)")
    vals = [dec(t, f"turnover {i + 1}", allow_negative=False) for i, t in enumerate(turnovers)]
    using_default = threshold is None
    th = DEFAULT_REGISTRATION_THRESHOLD if using_default else dec(threshold, "threshold", allow_negative=False)
    total = sum(vals, Decimal(0))
    return {"rolling_12_month_total": fmt(total), "threshold": fmt(th), "threshold_is_default": using_default,
            "over_threshold": total > th, "headroom": fmt(th - total),
            "advice": ("Over the threshold: you must normally register within 30 days of the end of the month it was exceeded." if total > th
                       else "Under the threshold on a rolling 12-month view."),
            "limits": "Counts only the 12 figures given; they must be VAT-taxable turnover. The separate 30-day forward-looking test is not checked.",
            "source": "https://www.gov.uk/vat-registration/when-to-register",
            "note": ("Default threshold used; it may be out of date. " if using_default else "") + NOTE}


@s.tool("vat_add", "Add VAT to a net amount. rate is a percentage or 'standard'/'reduced'/'zero'.",
        {"net": {"type": ["number", "string"]}, "rate": {"type": ["number", "string"], "description": "default standard"}}, ["net"])
def vat_add(net, rate="standard"):
    return {**add(net, rate), "note": NOTE}


@s.tool("vat_remove", "Split a VAT-inclusive (gross) amount into net and VAT.",
        {"gross": {"type": ["number", "string"]}, "rate": {"type": ["number", "string"]}}, ["gross"])
def vat_remove(gross, rate="standard"):
    return {**remove(gross, rate), "note": NOTE}


@s.tool("vat_breakdown", "VAT totals for many line items, each {net or gross, rate}. Max 500 items.",
        {"items": {"type": "array", "items": {"type": "object", "properties": {"description": {"type": "string"}, "net": {"type": ["number", "string"]},
                                                                               "gross": {"type": ["number", "string"]}, "rate": {"type": ["number", "string"]}}}}}, ["items"])
def vat_breakdown(items):
    return breakdown(items)


@s.tool("rates", "UK VAT rates (standard, reduced, zero) with the source.")
def rates():
    return {"standard_percent": str(RATES["standard"]), "reduced_percent": str(RATES["reduced"]), "zero_percent": str(RATES["zero"]),
            "source": "https://www.gov.uk/vat-rates", "date_checked": "2026-12-15 (from memory, not re-fetched)", "note": NOTE}


@s.tool("registration_threshold_check", "Compare the last 12 monthly VAT-taxable turnovers with the registration threshold. Pass threshold explicitly if you can; the default is flagged and may be out of date.",
        {"monthly_turnovers": {"type": "array", "items": {"type": ["number", "string"]}}, "threshold": {"type": ["number", "string"]}}, ["monthly_turnovers"])
def registration_threshold_check(monthly_turnovers, threshold=None):
    return threshold_check(monthly_turnovers, threshold)


if __name__ == "__main__":
    s.run()
