#!/usr/bin/env python3
"""MCP server: exact unit conversion (length, mass, volume, temperature, speed, area, data size, energy, pressure, time) with explanations."""
import os, re, sys
from decimal import Decimal, Context, ROUND_HALF_EVEN, localcontext
from fractions import Fraction as F
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server

# Limits: all factors are exact definitions (Fractions), so results are exact up to the rounding shown. Ambiguous names (gal, pt, qt, fl_oz,
# cup, ton, cal) are refused: you must say us_ or uk_. No currency, no fuel economy (mpg), no Mach (depends on air), no historic or regional units.
# Sources: NIST SP 811 / SI Brochure (metre, kg, lb, in, ft, yd, mi, nmi = exact), NIST Handbook 44 App. C (US liquid gallon = 231 in^3),
# UK Weights and Measures Act 1985 (imperial gallon = 4.54609 L), IEC 80000-13 (KiB etc.), ISO 80000-5 / BIPM (thermochemical calorie 4.184 J,
# IT BTU 1055.05585262 J, conventional mmHg), SI 2019 (eV = 1.602176634e-19 J). Checked 2026-12; verify for legal or engineering use.
s = Server("unit-convert", "0.1.0")

IN, LB, LBF_N = F(254, 10000), F(45359237, 100000000), F(45359237, 100000000) * F(980665, 100000)  # in (m), lb (kg), lbf (N)
GAL_US = 231 * IN ** 3 * 1000  # litres
GAL_UK = F(454609, 100000)  # litres
YEAR = F(365 * 86400) + F(86400, 4)  # Julian year in seconds
MMHG = F(133322387415, 10 ** 9)
BTU = F(105505585262, 10 ** 8)


def _u(base, aliases, note=None):
    return (F(base), aliases, note)


# category -> {canonical: (factor to base unit, aliases, note)}
T = {
    "length": {"base": "metre", "units": {
        "um": _u(F(1, 10 ** 6), ["micrometre", "micron", "micrometer"]), "mm": _u(F(1, 1000), ["millimetre", "millimeter"]),
        "cm": _u(F(1, 100), ["centimetre", "centimeter"]), "m": _u(1, ["metre", "meter", "metres", "meters"]), "km": _u(1000, ["kilometre", "kilometer"]),
        "in": _u(IN, ["inch", "inches"]), "ft": _u(12 * IN, ["foot", "feet"]), "yd": _u(36 * IN, ["yard", "yards"]),
        "mi": _u(63360 * IN, ["mile", "miles"], "international statute mile = 1609.344 m"),
        "nmi": _u(1852, ["nautical_mile", "nautical_miles"]), "fathom": _u(72 * IN, ["fathoms"]),
        "furlong": _u(7920 * IN, ["furlongs"]), "chain": _u(792 * IN, ["chains"]), "thou": _u(IN / 1000, ["mil"])}},
    "mass": {"base": "kilogram", "units": {
        "mg": _u(F(1, 10 ** 6), ["milligram"]), "g": _u(F(1, 1000), ["gram", "grams"]), "kg": _u(1, ["kilogram", "kilograms"]),
        "t": _u(1000, ["tonne", "metric_ton", "tonnes"]), "oz": _u(LB / 16, ["ounce", "ounces"], "avoirdupois ounce"),
        "lb": _u(LB, ["pound", "pounds", "lbs"], "avoirdupois pound = 0.45359237 kg"),
        "st": _u(14 * LB, ["stone"], "UK stone = 14 lb"), "us_ton": _u(2000 * LB, ["short_ton"], "US short ton = 2000 lb"),
        "uk_ton": _u(2240 * LB, ["long_ton", "imperial_ton"], "UK long ton = 2240 lb"),
        "troy_oz": _u(F(311034768, 10 ** 10), ["troy_ounce"], "31.1034768 g"), "ct": _u(F(2, 10000), ["carat"], "metric carat = 0.2 g"),
        "gr": _u(F(6479891, 10 ** 11), ["grain"], "64.79891 mg")}},
    "volume": {"base": "litre", "units": {
        "ml": _u(F(1, 1000), ["millilitre", "milliliter"]), "cl": _u(F(1, 100), ["centilitre"]), "l": _u(1, ["litre", "liter", "litres", "liters"]),
        "m3": _u(1000, ["cubic_metre", "cubic_meter"]), "cm3": _u(F(1, 1000), ["cubic_centimetre", "cc"]),
        "in3": _u(IN ** 3 * 1000, ["cubic_inch"]), "ft3": _u((12 * IN) ** 3 * 1000, ["cubic_foot"]),
        "us_gal": _u(GAL_US, ["us_gallon"], "US liquid gallon = 231 in3 = 3.785411784 L"),
        "us_qt": _u(GAL_US / 4, ["us_quart"]), "us_pt": _u(GAL_US / 8, ["us_pint"]), "us_cup": _u(GAL_US / 16, ["us_cups"], "US customary cup = 1/16 gal"),
        "us_fl_oz": _u(GAL_US / 128, ["us_fluid_ounce"]), "us_tbsp": _u(GAL_US / 256, ["us_tablespoon"]), "us_tsp": _u(GAL_US / 768, ["us_teaspoon"]),
        "uk_gal": _u(GAL_UK, ["imperial_gallon", "uk_gallon"], "imperial gallon = 4.54609 L"),
        "uk_qt": _u(GAL_UK / 4, ["uk_quart", "imperial_quart"]), "uk_pt": _u(GAL_UK / 8, ["uk_pint", "imperial_pint"], "imperial pint = 568.26125 ml"),
        "uk_fl_oz": _u(GAL_UK / 160, ["uk_fluid_ounce", "imperial_fl_oz"]), "uk_tbsp": _u(GAL_UK / 160 * F(5, 8), ["uk_tablespoon"], "17.7582 ml (UK imperial)"),
    }},
    "speed": {"base": "metre per second", "units": {
        "m/s": _u(1, ["mps"]), "km/h": _u(F(1000, 3600), ["kph", "kmh", "kmph"]), "mph": _u(F(63360 * IN, 3600), ["mi/h"]),
        "kn": _u(F(1852, 3600), ["knot", "knots", "kt"]), "ft/s": _u(12 * IN, ["fps"]), "cm/s": _u(F(1, 100), [])}},
    "area": {"base": "square metre", "units": {
        "mm2": _u(F(1, 10 ** 6), ["square_millimetre"]), "cm2": _u(F(1, 10 ** 4), ["square_centimetre"]), "m2": _u(1, ["square_metre", "sqm"]),
        "ha": _u(10 ** 4, ["hectare", "hectares"]), "km2": _u(10 ** 6, ["square_kilometre", "sqkm"]), "in2": _u(IN ** 2, ["square_inch", "sq_in"]),
        "ft2": _u((12 * IN) ** 2, ["square_foot", "square_feet", "sq_ft"]), "yd2": _u((36 * IN) ** 2, ["square_yard", "sq_yd"]),
        "acre": _u(43560 * (12 * IN) ** 2, ["acres"], "international acre = 4046.8564224 m2"), "mi2": _u((63360 * IN) ** 2, ["square_mile", "sq_mi"])}},
    "data": {"base": "byte", "case_sensitive": True, "units": {
        "bit": _u(F(1, 8), ["bits"]), "B": _u(1, ["byte", "bytes"]),
        "kB": _u(10 ** 3, ["kilobyte"], "decimal (SI): 1000 bytes"), "MB": _u(10 ** 6, ["megabyte"], "decimal"), "GB": _u(10 ** 9, ["gigabyte"], "decimal"),
        "TB": _u(10 ** 12, ["terabyte"], "decimal"), "PB": _u(10 ** 15, ["petabyte"], "decimal"),
        "KiB": _u(2 ** 10, ["kibibyte"], "binary (IEC): 1024 bytes"), "MiB": _u(2 ** 20, ["mebibyte"], "binary"), "GiB": _u(2 ** 30, ["gibibyte"], "binary"),
        "TiB": _u(2 ** 40, ["tebibyte"], "binary"), "PiB": _u(2 ** 50, ["pebibyte"], "binary"),
        "kbit": _u(F(1000, 8), ["kilobit", "kb"], "decimal bits"), "Mbit": _u(F(10 ** 6, 8), ["megabit", "Mb"]), "Gbit": _u(F(10 ** 9, 8), ["gigabit", "Gb"]),
        "Tbit": _u(F(10 ** 12, 8), ["terabit", "Tb"])}},
    "energy": {"base": "joule", "units": {
        "J": _u(1, ["joule", "joules"]), "kJ": _u(1000, ["kilojoule"]), "MJ": _u(10 ** 6, ["megajoule"]),
        "cal": _u(F(4184, 1000), ["calorie", "thermochemical_calorie"], "thermochemical calorie = 4.184 J (small calorie)"),
        "kcal": _u(4184, ["kilocalorie", "food_calorie", "Cal"], "= 4184 J; the 'calories' on food labels"),
        "Wh": _u(3600, ["watt_hour"]), "kWh": _u(3600000, ["kilowatt_hour"]), "BTU": _u(BTU, ["btu"], "International Table BTU = 1055.05585262 J"),
        "eV": _u(F(1602176634, 10 ** 28), ["electronvolt"], "exact since 2019"), "ft_lbf": _u(12 * IN * LBF_N, ["foot_pound"]),
        "therm": _u(100000 * BTU, ["therms"], "100,000 BTU (IT)")}},
    "pressure": {"base": "pascal", "units": {
        "Pa": _u(1, ["pascal"]), "hPa": _u(100, ["mbar", "millibar"]), "kPa": _u(1000, ["kilopascal"]), "MPa": _u(10 ** 6, ["megapascal"]),
        "bar": _u(10 ** 5, []), "atm": _u(101325, ["atmosphere"], "standard atmosphere = 101325 Pa"),
        "psi": _u(LBF_N / IN ** 2, ["lbf/in2"], "pound-force per square inch"), "torr": _u(F(101325, 760), []),
        "mmHg": _u(MMHG, ["mm_hg"], "conventional millimetre of mercury = 133.322387415 Pa"), "inHg": _u(MMHG * F(254, 10), ["in_hg"])}},
    "time": {"base": "second", "units": {
        "ns": _u(F(1, 10 ** 9), ["nanosecond"]), "us": _u(F(1, 10 ** 6), ["microsecond"]), "ms": _u(F(1, 1000), ["millisecond"]),
        "s": _u(1, ["sec", "second", "seconds"]), "min": _u(60, ["minute", "minutes"]), "h": _u(3600, ["hr", "hour", "hours"]),
        "day": _u(86400, ["d", "days"]), "week": _u(7 * 86400, ["weeks", "wk"]),
        "month": _u(YEAR / 12, ["months"], "average month = 1/12 of a Julian year (30.4375 days); real months vary"),
        "year": _u(YEAR, ["years", "yr"], "Julian year = 365.25 days; real calendar years vary (use date_math for dates)")}},
}
TEMP = {"C": ["celsius", "degc", "°C"], "F": ["fahrenheit", "degf", "°F"], "K": ["kelvin"], "R": ["rankine", "°R"]}
TEMP_ABS_ZERO_K = F(0)
AMBIGUOUS = {"gal": "us_gal or uk_gal", "gallon": "us_gal or uk_gal", "gallons": "us_gal or uk_gal", "pt": "us_pt or uk_pt", "pint": "us_pt or uk_pt",
             "qt": "us_qt or uk_qt", "quart": "us_qt or uk_qt", "fl_oz": "us_fl_oz or uk_fl_oz", "floz": "us_fl_oz or uk_fl_oz",
             "cup": "us_cup (there is no standard UK cup)", "tbsp": "us_tbsp or uk_tbsp (metric spoon is 15 ml)", "tsp": "us_tsp (metric teaspoon is 5 ml)",
             "ton": "us_ton, uk_ton or t (metric tonne)", "tons": "us_ton, uk_ton or t", "oz_t": "troy_oz"}

EXACT, LOWER = {}, {}  # exact spelling -> {(category, unit)}; lower-case spelling -> same (a fallback)
for cat, spec in T.items():
    for canon, (_, aliases, _n) in spec["units"].items():
        for name in [canon] + aliases:
            EXACT.setdefault(name, set()).add((cat, canon))
            # data units differ only by case (MB vs Mb, kB vs kb), so only long lower-case words may be matched loosely
            if not spec.get("case_sensitive") or (len(name) >= 4 and name.islower()):
                LOWER.setdefault(name.lower(), set()).add((cat, canon))
for canon, aliases in TEMP.items():
    for name in [canon] + aliases:
        EXACT.setdefault(name, set()).add(("temperature", canon))
        LOWER.setdefault(name.lower(), set()).add(("temperature", canon))


def resolve(name):
    if not isinstance(name, str) or not name.strip():
        raise ValueError("unit must be a non-empty string")
    n = name.strip()
    for cand in (n, n.replace(" ", "_").replace("-", "_")):
        if len(EXACT.get(cand, ())) == 1:
            return next(iter(EXACT[cand]))
    low = n.lower().replace(" ", "_").replace("-", "_")
    if low in AMBIGUOUS:
        raise ValueError(f"'{n}' is ambiguous: say {AMBIGUOUS[low]}")
    cands = LOWER.get(low, set())
    if not cands and any(u.lower() == low for u in T["data"]["units"]):
        raise ValueError(f"'{n}' is ambiguous or mis-capitalised: data units are case-sensitive (MB megabyte, Mbit megabit, kB kilobyte, kbit kilobit, B byte, bit)")
    if len(cands) == 1:
        return next(iter(cands))
    if not cands:
        raise ValueError(f"unknown unit '{n}' (use list_units to see what is supported)")
    raise ValueError(f"'{n}' is ambiguous: could be {', '.join(sorted(u for _, u in cands))}")


def parse_value(v):
    if isinstance(v, bool) or v is None:
        raise ValueError("value must be a number")
    if isinstance(v, int):
        return F(v)
    if isinstance(v, float):
        if v != v or v in (float("inf"), float("-inf")):
            raise ValueError("value must be finite")
        return F(Decimal(repr(v)))
    if isinstance(v, str):
        t = v.strip().replace(",", "")
        if len(t) > 60:
            raise ValueError("value is too long")
        if re.fullmatch(r"[+-]?\d+\s*/\s*\d+", t):
            n, d = re.split(r"\s*/\s*", t)
            if int(d) == 0:
                raise ValueError("division by zero in value")
            return F(int(n), int(d))
        try:
            d = Decimal(t)
        except Exception:
            raise ValueError(f"cannot read '{v}' as a number")
        if not d.is_finite():
            raise ValueError("value must be finite")
        if abs(d.adjusted()) > 300:
            raise ValueError("value is out of range")
        return F(d)
    raise ValueError("value must be a number or numeric string")


def to_kelvin(x, u):
    return {"K": x, "C": x + F(27315, 100), "F": (x + F(45967, 100)) * F(5, 9), "R": x * F(5, 9)}[u]


def from_kelvin(k, u):
    return {"K": k, "C": k - F(27315, 100), "F": k * F(9, 5) - F(45967, 100), "R": k * F(9, 5)}[u]


def digits(fr, sig):
    ctx = Context(prec=sig, rounding=ROUND_HALF_EVEN, Emax=10 ** 6, Emin=-10 ** 6)
    d = ctx.divide(Decimal(fr.numerator), Decimal(fr.denominator))
    if d == 0:
        return "0"
    if -7 < d.adjusted() < 18:
        out = format(d, "f")
        return out.rstrip("0").rstrip(".") if "." in out else out
    return str(d.normalize())


def exact_decimal(fr):
    """Exact decimal string if the fraction terminates and is short, else None."""
    den = fr.denominator
    for p in (2, 5):
        while den % p == 0:
            den //= p
    if den != 1:
        return None
    k = 0
    while (fr * 10 ** k).denominator != 1:
        k += 1
    n = fr * 10 ** k
    if len(str(abs(n.numerator))) > 60:
        return None
    sign = "-" if n < 0 else ""
    q = str(abs(n.numerator)).rjust(k + 1, "0")
    return sign + (q[:-k] + "." + q[-k:] if k else q)


def do_convert(value, from_unit, to_unit, sig=12):
    x = parse_value(value)
    if isinstance(sig, bool) or not isinstance(sig, int) or not 1 <= sig <= 40:
        raise ValueError("precision must be 1-40 significant digits")
    (c1, u1), (c2, u2) = resolve(from_unit), resolve(to_unit)
    if c1 != c2:
        raise ValueError(f"cannot convert {c1} ({u1}) to {c2} ({u2})")
    if c1 == "temperature":
        if to_kelvin(x, u1) < 0:
            raise ValueError(f"{value} {u1} is below absolute zero")
        out = from_kelvin(to_kelvin(x, u1), u2)
        factor = None
    else:
        units = T[c1]["units"]
        factor = units[u1][0] / units[u2][0]
        out = x * factor
    return c1, u1, u2, x, out, factor


@s.tool("convert", "Convert a value between units of the same category. Exact rational arithmetic; 'result' is rounded to `precision` significant "
        "digits and 'exact' gives the full decimal when it terminates. Ambiguous names such as gal/pt/ton are refused: say us_gal or uk_gal.",
        {"value": {"type": ["number", "string"]}, "from_unit": {"type": "string"}, "to_unit": {"type": "string"},
         "precision": {"type": "integer", "description": "significant digits, default 12"}}, ["value", "from_unit", "to_unit"])
def convert(value, from_unit, to_unit, precision=12):
    cat, u1, u2, x, out, _ = do_convert(value, from_unit, to_unit, precision)
    return {"category": cat, "input": f"{digits(x, 40)} {u1}", "result": digits(out, precision), "unit": u2, "exact": exact_decimal(out),
            "note": "Rounded to the requested significant digits; check the source standard for legal or engineering use."}


@s.tool("list_units", "List supported categories, or the units (with aliases and definitions) in one category.",
        {"category": {"type": "string", "description": "length, mass, volume, temperature, speed, area, data, energy, pressure, time"}})
def list_units(category=None):
    cats = list(T) + ["temperature"]
    if not category:
        return {"categories": cats}
    c = str(category).strip().lower()
    if c not in cats:
        raise ValueError(f"unknown category '{category}'; choose from {', '.join(cats)}")
    if c == "temperature":
        return {"category": c, "units": [{"unit": k, "aliases": v} for k, v in TEMP.items()], "base": "kelvin (via exact formulas)"}
    spec = T[c]
    return {"category": c, "base_unit": spec["base"], "case_sensitive": bool(spec.get("case_sensitive")),
            "units": [{"unit": k, "aliases": a, "equals_base": digits(f, 15), **({"note": n} if n else {})} for k, (f, a, n) in spec["units"].items()]}


@s.tool("explain_conversion", "Show the working for a conversion step by step (factor to the base unit, then to the target), with the definitions used.",
        {"value": {"type": ["number", "string"]}, "from_unit": {"type": "string"}, "to_unit": {"type": "string"}}, ["value", "from_unit", "to_unit"])
def explain_conversion(value, from_unit, to_unit):
    cat, u1, u2, x, out, factor = do_convert(value, from_unit, to_unit, 12)
    if cat == "temperature":
        k = to_kelvin(x, u1)
        steps = [f"Temperatures are offset scales, so a plain multiplier is not enough. Go via kelvin.",
                 f"{digits(x, 15)} {u1} -> kelvin: " + {"K": "already kelvin", "C": "K = C + 273.15", "F": "K = (F + 459.67) x 5/9", "R": "K = R x 5/9"}[u1] + f" = {digits(k, 15)} K",
                 f"kelvin -> {u2}: " + {"K": "already kelvin", "C": "C = K - 273.15", "F": "F = K x 9/5 - 459.67", "R": "R = K x 9/5"}[u2] + f" = {digits(out, 15)} {u2}"]
    else:
        units = T[cat]["units"]
        notes = [f"{u}: {n}" for u, n in ((u1, units[u1][2]), (u2, units[u2][2])) if n]
        steps = [f"1 {u1} = {digits(units[u1][0], 20)} {T[cat]['base']}(s) and 1 {u2} = {digits(units[u2][0], 20)} {T[cat]['base']}(s).",
                 f"Factor = {digits(units[u1][0], 20)} / {digits(units[u2][0], 20)} = {digits(factor, 20)} {u2} per {u1}.",
                 f"{digits(x, 20)} x {digits(factor, 20)} = {digits(out, 20)} {u2}."] + notes
    return {"category": cat, "result": digits(out, 12), "unit": u2, "exact": exact_decimal(out), "steps": steps}


if __name__ == "__main__":
    s.run()
