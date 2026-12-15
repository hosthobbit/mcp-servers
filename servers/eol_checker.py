#!/usr/bin/env python3
"""MCP server: end-of-life and support status for PHP, WordPress, Node.js, MySQL, Ubuntu and more, from endoflife.date."""
import datetime, json, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _http

# Source: https://endoflife.date/api/<product>.json (public, no key; checked live 2026-12-15). Dates are community-
# maintained; always confirm with the vendor before a compliance decision. "security-only" means the cycle is past
# its active-support date but before EOL (the 'support' field); products without that field only show supported/EOL.
# Limits: matches by release cycle (for example 8.2 or 22.04), so a distro's back-ported fixes are not visible here.
s = Server("eol-checker", "0.1.0")
BASE = "https://endoflife.date/api"
PRODUCT = re.compile(r"^[a-z0-9][a-z0-9._+\-]{0,60}$")
CAP = 50

# FALLBACK SNAPSHOT, PHP ONLY. Written 2026-12-15 from endoflife.date/api/php.json. MAY BE OUT OF DATE, check
# endoflife.date. Used only if the live API cannot be reached, and flagged in the result when it is.
PHP_SNAPSHOT_DATE = "2026-12-15"
PHP_SNAPSHOT = [  # cycle, eol, active-support-ends
    {"cycle": "8.6", "eol": "2030-12-31", "support": "2028-12-31"},
    {"cycle": "8.5", "eol": "2029-12-31", "support": "2027-12-31"},
    {"cycle": "8.4", "eol": "2028-12-31", "support": "2026-12-31"},
    {"cycle": "8.3", "eol": "2027-12-31", "support": "2025-12-31"},
    {"cycle": "8.2", "eol": "2026-12-31", "support": "2024-12-31"},
    {"cycle": "8.1", "eol": "2025-12-31", "support": "2023-11-25"},
    {"cycle": "8.0", "eol": "2023-11-26", "support": "2022-11-26"},
    {"cycle": "7.4", "eol": "2022-11-28", "support": "2021-11-28"},
]
SNAPSHOT_WARNING = (f"Offline fallback snapshot of PHP dates written {PHP_SNAPSHOT_DATE}; may be out of date, check endoflife.date.")


def _product(p):
    p = p.strip().lower() if isinstance(p, str) else ""
    if not PRODUCT.match(p):
        raise ValueError("product must be an endoflife.date slug such as php, wordpress, nodejs, mysql, ubuntu")
    return p


def load(product):
    """Return (cycles_list, source_note). Raises ValueError for unknown product or unreachable API (except php fallback)."""
    product = _product(product)
    try:
        status, _, body = _http.get(f"{BASE}/{product}.json", max_bytes=1024 * 1024)
    except (OSError, ValueError) as e:
        if product == "php" and not isinstance(e, ValueError):
            return [dict(c) for c in PHP_SNAPSHOT], SNAPSHOT_WARNING
        raise ValueError(f"could not reach endoflife.date: {e}")
    if status == 404:
        raise ValueError(f"unknown product '{product}' (see https://endoflife.date for product slugs)")
    if status != 200:
        if product == "php":
            return [dict(c) for c in PHP_SNAPSHOT], SNAPSHOT_WARNING
        raise ValueError(f"HTTP {status} from endoflife.date")
    try:
        j = json.loads(body.decode("utf-8", "replace"))
    except ValueError:
        raise ValueError("endoflife.date returned something that is not JSON")
    if not isinstance(j, list):
        raise ValueError("unexpected response from endoflife.date")
    return j, f"endoflife.date live API ({BASE}/{product}.json)"


def _d(v):
    """date string -> date; True -> already past (today-ish marker); False/None -> None."""
    if isinstance(v, str):
        try:
            return datetime.date.fromisoformat(v[:10])
        except ValueError:
            return None
    return None


def cycle_status(c, today):
    eol, sup = c.get("eol"), c.get("support")
    ed, sd = _d(eol), _d(sup)
    if eol is True or (ed and ed <= today):
        return "EOL"
    if sup is True or (sd and sd <= today):
        return "security-only"
    return "supported"


def find_cycle(cycles, version):
    v = str(version).strip().lstrip("vV")
    best = None
    for c in cycles:
        cy = str(c.get("cycle"))
        if v == cy or v.startswith(cy + ".") or v.startswith(cy + "-"):
            if best is None or len(cy) > len(str(best.get("cycle"))):
                best = c
    return best


def row(c, today):
    return {"cycle": c.get("cycle"), "status": cycle_status(c, today), "eol": c.get("eol"), "active_support_until": c.get("support"),
            "latest": c.get("latest"), "lts": c.get("lts")}


def check_one(cycles, version, today):
    c = find_cycle(cycles, version)
    if not c:
        return {"version": version, "status": "unknown", "message": "No matching release cycle found (too new, too old, or a different version scheme)."}
    r = row(c, today)
    r["version"] = version
    if r["status"] == "EOL" and isinstance(c.get("eol"), str):
        r["message"] = f"End of life since {c['eol']}: no security fixes from the vendor."
    return r


def _today():
    return datetime.date.today()


@s.tool("product_eol", "Release cycles for one product from endoflife.date (e.g. php, wordpress, nodejs, mysql, ubuntu) with status today (supported / security-only / EOL), EOL date and latest patch. Newest 50 cycles. Community-maintained dates: confirm with the vendor.",
        {"product": {"type": "string", "description": "endoflife.date slug"}}, ["product"])
def product_eol(product):
    cycles, src = load(product)
    t = _today()
    return {"product": _product(product), "today": t.isoformat(), "source": src, "cycles": [row(c, t) for c in cycles[:CAP]],
            "truncated": len(cycles) > CAP, "notes": ["Check endoflife.date or the vendor before relying on a date."]}


@s.tool("check_versions", "Check up to 25 {product, version} pairs and say supported / security-only / EOL with the EOL date. Matches the release cycle (8.2.10 -> 8.2). Unknown products or versions are reported per item, not as a failure of the whole call.",
        {"items": {"type": "array", "maxItems": 25, "items": {"type": "object", "properties": {"product": {"type": "string"}, "version": {"type": "string"}}, "required": ["product", "version"]}}},
        ["items"])
def check_versions(items):
    if not isinstance(items, list) or not items:
        raise ValueError("items must be a non-empty list of {product, version}")
    if len(items) > 25:
        raise ValueError("at most 25 items per call")
    t, cache, out, sources = _today(), {}, [], set()
    for it in items:
        if not isinstance(it, dict) or not it.get("product") or not it.get("version"):
            raise ValueError("each item needs product and version")
        p = _product(it["product"])
        if p not in cache:
            try:
                cache[p] = load(p)
            except ValueError as e:
                cache[p] = e
        if isinstance(cache[p], ValueError):
            out.append({"product": p, "version": str(it["version"])[:40], "status": "error", "message": str(cache[p])})
            continue
        cycles, src = cache[p]
        if "fallback" in src.lower():
            sources.add(src)
        r = check_one(cycles, str(it["version"])[:40], t)
        r["product"] = p
        out.append(r)
    return {"today": t.isoformat(), "results": out, "warnings": sorted(sources), "notes": ["Cycle-level dates only; check endoflife.date or the vendor before relying on them."]}


@s.tool("supported_php", "PHP versions that are not yet EOL today, with active-support and EOL dates. Uses endoflife.date; falls back to a small dated snapshot if offline (flagged in the result).")
def supported_php():
    cycles, src = load("php")
    t = _today()
    rows = [row(c, t) for c in cycles]
    live = [r for r in rows if r["status"] != "EOL"]
    return {"today": t.isoformat(), "source": src, "supported": live[:CAP], "notes": ["Check endoflife.date before relying on a date."]}


@s.tool("upcoming_eol", "Release cycles of the given products (max 10) whose EOL date falls within the next N days (default 180, max 3650), soonest first. Community-maintained dates: confirm with the vendor.",
        {"products": {"type": "array", "maxItems": 10, "items": {"type": "string"}}, "days": {"type": "integer", "minimum": 1, "maximum": 3650}}, ["products"])
def upcoming_eol(products, days=180):
    if not isinstance(products, list) or not products:
        raise ValueError("products must be a non-empty list, e.g. ['php','nodejs']")
    if len(products) > 10:
        raise ValueError("at most 10 products per call")
    if isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= 3650:
        raise ValueError("days must be an integer from 1 to 3650")
    t = _today()
    end = t + datetime.timedelta(days=days)
    hits, warnings = [], set()
    for p in products:
        cycles, src = load(p)
        if "fallback" in src.lower():
            warnings.add(src)
        for c in cycles:
            ed = _d(c.get("eol"))
            if ed and t < ed <= end:
                r = row(c, t)
                r.update(product=_product(p), days_left=(ed - t).days)
                hits.append(r)
    hits.sort(key=lambda r: r["days_left"])
    return {"today": t.isoformat(), "within_days": days, "count": len(hits), "upcoming": hits[:CAP], "truncated": len(hits) > CAP, "warnings": sorted(warnings)}


if __name__ == "__main__":
    s.run()
