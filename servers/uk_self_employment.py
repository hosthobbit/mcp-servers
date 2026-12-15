#!/usr/bin/env python3
"""MCP server: summarise bank-statement CSVs into UK Universal Credit assessment periods (income and expenses separately) and work out simplified mileage."""
import csv, datetime as dt, io, os, re, sys
from collections import Counter
from decimal import Decimal, ROUND_HALF_UP, InvalidOperation
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _sandbox
from uk_tax_dates import uc_period

# Limits: classifies by SIGN ONLY (money in = income, money out = expense). Transfers between your own accounts, loans,
# refunds, personal spending and VAT are NOT separated: review the output yourself. Not accounting or benefits advice.
# Duplicates: the same date + amount + description seen in more than one statement file is counted once; identical
# transactions repeated within a single file are kept (they are usually real, e.g. two coffees). Files are read only
# inside MCP_ROOT. Raw rows are never returned beyond small redacted samples. Assumes one currency (GBP).
# HMRC simplified mileage rates. Source: https://www.gov.uk/simpler-income-tax-simplified-expenses/vehicles
# Checked by web search 2026-12-15 (search snippets, not the live page; MEDIUM confidence): the first-10,000-miles car/van rate
# rose from 45p to 55p for the 2026-27 tax year (from 6 April 2026); 25p after 10,000 and motorcycle 24p unchanged.
# Some older gov.uk pages still show 45p. Bicycle 20p comes from the employee mileage tables, not self-employed simplified expenses.
CAR_VAN_RATE_FIRST_BY_YEAR = {2025: Decimal("0.45"), 2026: Decimal("0.55")}   # key = tax year START year; later years use the latest known
CAR_VAN_RATE_FIRST = Decimal("0.45")     # kept for compatibility: rate for tax years before 2026-27
CAR_VAN_RATE_AFTER = Decimal("0.25")     # per mile after that
CAR_VAN_THRESHOLD = Decimal("10000")
MOTORCYCLE_RATE = Decimal("0.24")        # flat per mile
BICYCLE_RATE = Decimal("0.20")           # flat per mile
NOTE = "Check the official source (gov.uk) before relying on rates or figures."
MAX_FILES, MAX_ROWS, MAX_SAMPLE, MAX_LISTED_DUPES = 24, 20000, 5, 20
PENNY = Decimal("0.01")

s = Server("uk-self-employment", "0.1.0")

DATE_NAMES = ("date", "transaction date", "posting date", "booking date", "trans date", "processed date")
AMOUNT_NAMES = ("amount", "value", "transaction amount", "amount (gbp)", "gbp amount")
IN_NAMES = ("paid in", "money in", "credit", "credits", "credit amount", "deposit", "paid_in")
OUT_NAMES = ("paid out", "money out", "debit", "debits", "debit amount", "withdrawal", "paid_out")
DESC_NAMES = ("description", "details", "narrative", "memo", "reference", "transaction description", "name", "payee")
DATE_FORMATS = ("%Y-%m-%d", "%d/%m/%Y", "%d/%m/%y", "%d-%m-%Y", "%d %b %Y", "%d %B %Y", "%Y/%m/%d", "%d-%b-%Y", "%d-%b-%y")


def dmoney(v):
    return v.quantize(PENNY, rounding=ROUND_HALF_UP)


def parse_amount(x):
    t = str(x or "").strip().replace("£", "").replace(",", "").replace(" ", "")
    if not t:
        return None
    neg = t.startswith("(") and t.endswith(")")
    t = t.strip("()")
    if t.upper().endswith("DR"):
        neg, t = True, t[:-2]
    elif t.upper().endswith("CR"):
        t = t[:-2]
    try:
        d = Decimal(t)
    except InvalidOperation:
        return None
    return -abs(d) if neg else d


def parse_date(x):
    t = str(x or "").strip()
    for f in DATE_FORMATS:
        try:
            return dt.datetime.strptime(t, f).date()
        except ValueError:
            pass
    return None


def pick(headers, names, given=None):
    low = {h.strip().lower(): h for h in headers}
    if given:
        if given.strip().lower() not in low:
            raise ValueError(f"column {given!r} not found; columns are {list(headers)}")
        return low[given.strip().lower()]
    for n in names:
        if n in low:
            return low[n]
    return None


def redact(desc):
    """Keep only a short hint of the payee; hide digits and the rest."""
    w = re.sub(r"\d", "#", str(desc or "").strip()).split(" ")[0][:4]
    return (w + "***") if w else "***"


def parse_csv(text, date_col=None, amount_col=None, description_col=None):
    """Return (rows, info). rows: list of (date, Decimal amount, description). Skips unparseable rows, counted in info."""
    rd = csv.reader(io.StringIO(text.lstrip("﻿")))
    hdr = None
    for row in rd:  # tolerate preamble lines: first row containing a date-like header
        if any(c.strip().lower() in DATE_NAMES or (date_col and c.strip().lower() == date_col.strip().lower()) for c in row):
            hdr = [c.strip() for c in row]
            break
    if hdr is None:
        raise ValueError("could not find a header row with a date column; pass date_col")
    dc = pick(hdr, DATE_NAMES, date_col)
    ac = pick(hdr, AMOUNT_NAMES, amount_col)
    ic = oc = None
    if not ac:
        ic, oc = pick(hdr, IN_NAMES), pick(hdr, OUT_NAMES)
        if not (ic and oc):
            raise ValueError(f"could not find an amount column (or paid in/paid out pair); columns are {hdr}; pass amount_col")
    dsc = pick(hdr, DESC_NAMES, description_col) if (description_col or any(h.lower() in DESC_NAMES for h in hdr)) else None
    ix = {h: i for i, h in enumerate(hdr)}
    rows, bad = [], 0
    for row in rd:
        if not any(c.strip() for c in row):
            continue
        if len(rows) + bad >= MAX_ROWS:
            raise ValueError(f"too many rows (limit {MAX_ROWS})")
        try:
            d = parse_date(row[ix[dc]])
            if ac:
                a = parse_amount(row[ix[ac]])
            else:
                i_, o_ = parse_amount(row[ix[ic]]), parse_amount(row[ix[oc]])
                a = (abs(i_) if i_ else Decimal(0)) - (abs(o_) if o_ else Decimal(0)) if (i_ or o_) else None
            desc = row[ix[dsc]].strip() if dsc and ix[dsc] < len(row) else ""
        except IndexError:
            d = a = None
            desc = ""
        if d is None or a is None:
            bad += 1
            continue
        rows.append((d, a, desc))
    return rows, {"date_column": dc, "amount_column": ac or f"{ic} / {oc}", "description_column": dsc, "rows_skipped_unparseable": bad}


def dedupe(files):
    """files: list of row lists. A key seen n_f times in file f is kept max_f(n_f) times overall. Returns (rows, removed)."""
    per = []
    for rows in files:
        c = Counter()
        for r in rows:
            c[(r[0], r[1], re.sub(r"\s+", " ", r[2].strip().lower()))] += 1
        per.append(c)
    keep_n = Counter()
    for c in per:
        for k, n in c.items():
            keep_n[k] = max(keep_n[k], n)
    seen, kept, removed = Counter(), [], []
    for rows in files:
        for r in rows:
            k = (r[0], r[1], re.sub(r"\s+", " ", r[2].strip().lower()))
            if seen[k] < keep_n[k]:
                seen[k] += 1
                kept.append(r)
            else:
                removed.append(r)
    return kept, removed


def summarise(files, start_day=8, sample=0, do_redact=True):
    if isinstance(start_day, bool) or not isinstance(start_day, int) or not 1 <= start_day <= 31:
        raise ValueError("period_start_day must be a whole number from 1 to 31")
    if isinstance(sample, bool) or not isinstance(sample, int) or not 0 <= sample <= MAX_SAMPLE:
        raise ValueError(f"sample must be 0 to {MAX_SAMPLE}")
    rows, removed = dedupe(files)
    periods = {}
    for d, a, desc in rows:
        st, en = uc_period(d, start_day)
        p = periods.setdefault(st, {"period_start": st.isoformat(), "period_end": en.isoformat(), "income_total": Decimal(0), "expense_total": Decimal(0),
                                    "income_count": 0, "expense_count": 0, "sample": []})
        if a > 0:
            p["income_total"] += a; p["income_count"] += 1
        elif a < 0:
            p["expense_total"] += -a; p["expense_count"] += 1
        if len(p["sample"]) < sample:
            p["sample"].append({"date": d.isoformat(), "amount": str(dmoney(a)), "description": redact(desc) if do_redact else desc[:60]})
    out = []
    for st in sorted(periods):
        p = periods[st]
        p["income_total"], p["expense_total"] = str(dmoney(p["income_total"])), str(dmoney(p["expense_total"]))
        if not sample:
            del p["sample"]
        out.append(p)
    dup = [{"date": d.isoformat(), "amount": str(dmoney(a)), "description": redact(x) if do_redact else x[:60]} for d, a, x in removed[:MAX_LISTED_DUPES]]
    return {"periods": out[:120], "period_count": len(out), "transactions_used": len(rows), "duplicates_removed": len(removed), "duplicates_listed": dup,
            "descriptions_redacted": do_redact,
            "limits": "Income = money in, expenses = money out, by sign only. Own-account transfers, loans, refunds and personal spending are NOT separated: review before reporting. Amounts shown as positive numbers.",
            "note": NOTE}


def load_files(path, more_paths=None):
    paths = [path] + list(more_paths or [])
    if len(paths) > MAX_FILES:
        raise ValueError(f"too many files (limit {MAX_FILES})")
    todo = []
    for p in paths:
        full = _sandbox.safe_path(p)
        if os.path.isdir(full):
            todo += sorted(os.path.join(p, f) for f in os.listdir(full) if f.lower().endswith(".csv"))
        else:
            todo.append(p)
    if not todo:
        raise ValueError("no CSV files found")
    return todo[:MAX_FILES]


def read_all(path, more_paths, **cols):
    files, infos = [], []
    for p in load_files(path, more_paths):
        rows, info = parse_csv(_sandbox.read_text(p), **cols)
        files.append(rows)
        infos.append({"file": os.path.basename(p), "rows": len(rows), **info})
    return files, infos


COLS = {"date_col": {"type": "string"}, "amount_col": {"type": "string"}, "description_col": {"type": "string"}}


@s.tool("summarise_bank_csv", "Per Universal Credit assessment period (monthly, default 8th to 7th): total income and total expenses SEPARATELY from bank CSV file(s) or a folder of CSVs, removing duplicates across overlapping statements. Descriptions are redacted by default.",
        {"path": {"type": "string", "description": "CSV file or folder, inside MCP_ROOT"}, "more_paths": {"type": "array", "items": {"type": "string"}},
         "period_start_day": {"type": "integer"}, **COLS, "sample": {"type": "integer", "description": "0-5 sample rows per period, default 0"},
         "redact": {"type": "boolean", "description": "default true"}}, ["path"])
def summarise_bank_csv(path, more_paths=None, period_start_day=8, date_col=None, amount_col=None, description_col=None, sample=0, redact=True):
    files, infos = read_all(path, more_paths, date_col=date_col, amount_col=amount_col, description_col=description_col)
    return {**summarise(files, period_start_day, sample, bool(redact)), "files": infos}


@s.tool("list_periods", "List the assessment periods covered by bank CSV file(s) with transaction counts (no amounts, no descriptions).",
        {"path": {"type": "string"}, "more_paths": {"type": "array", "items": {"type": "string"}}, "period_start_day": {"type": "integer"}, **COLS}, ["path"])
def list_periods(path, more_paths=None, period_start_day=8, date_col=None, amount_col=None, description_col=None):
    files, infos = read_all(path, more_paths, date_col=date_col, amount_col=amount_col, description_col=description_col)
    res = summarise(files, period_start_day)
    return {"periods": [{k: p[k] for k in ("period_start", "period_end")} | {"transactions": p["income_count"] + p["expense_count"]} for p in res["periods"]],
            "files": infos, "note": NOTE}


@s.tool("mileage_claim", "HMRC simplified-expenses mileage: car/van first 10,000 business miles in the tax year at 45p (to 5 Apr 2026) or 55p (from 6 Apr 2026), then 25p; motorcycle 24p; bicycle 20p (employee table). Pass tax_year (start year) to be explicit.",
        {"miles": {"type": ["number", "string"]}, "tax_year_miles_so_far": {"type": ["number", "string"], "description": "business miles already claimed this tax year, default 0"},
         "vehicle": {"type": "string", "enum": ["car", "motorcycle", "bicycle"]},
         "tax_year": {"type": "integer", "description": "tax year START year, e.g. 2026 for 2026-27; default: the current UK tax year"}}, ["miles"])
def mileage_claim(miles, tax_year_miles_so_far=0, vehicle="car", tax_year=None):
    def num(v, n):
        try:
            if isinstance(v, bool):
                raise InvalidOperation
            d = Decimal(str(v).replace(",", "").strip())
        except InvalidOperation:
            raise ValueError(f"{n} must be a number")
        if not d.is_finite() or d < 0 or d > Decimal("1000000"):
            raise ValueError(f"{n} must be between 0 and 1,000,000")
        return d
    m, so_far = num(miles, "miles"), num(tax_year_miles_so_far, "tax_year_miles_so_far")
    v = str(vehicle).strip().lower()
    if v == "car" or v == "van":
        if tax_year is None:
            t = dt.date.today()
            tax_year = t.year if (t.month, t.day) >= (4, 6) else t.year - 1
        ty = int(tax_year)
        rate_first = CAR_VAN_RATE_FIRST if ty < 2026 else CAR_VAN_RATE_FIRST_BY_YEAR[max(CAR_VAN_RATE_FIRST_BY_YEAR)]
        first = max(Decimal(0), min(m, CAR_VAN_THRESHOLD - so_far))
        after = m - first
        amt = first * rate_first + after * CAR_VAN_RATE_AFTER
        det = {"tax_year": f"{ty}-{str(ty + 1)[2:]}", "first_10000_rate_per_mile": str(rate_first), "miles_at_first_rate": str(first), "miles_at_25p": str(after)}
    elif v == "motorcycle":
        amt, det = m * MOTORCYCLE_RATE, {"rate_per_mile": str(MOTORCYCLE_RATE)}
    elif v == "bicycle":
        amt, det = m * BICYCLE_RATE, {"rate_per_mile": str(BICYCLE_RATE)}
    else:
        raise ValueError("vehicle must be car, motorcycle or bicycle")
    return {"vehicle": v, "miles": str(m), "claim_gbp": str(dmoney(amt)), **det, "source": "https://www.gov.uk/simpler-income-tax-simplified-expenses/vehicles",
            "note": "Only business miles count, and you cannot claim simplified mileage and actual vehicle costs together. " + NOTE}


if __name__ == "__main__":
    s.run()
