#!/usr/bin/env python3
"""MCP server: numbers to and from words (British style, cheque wording), Roman numerals, ordinals, formatting, bases, primes, gcd/lcm."""
import math, os, re, sys
from decimal import Decimal, ROUND_HALF_UP, ROUND_HALF_EVEN, localcontext
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server

# Limits: English only (en-GB: short scale, so a billion is 10^9; "and" after hundreds and before a final 1-99, no commas). Words cover up to
# 10^36 - 1 (decillion). Cheque wording supports GBP, EUR, USD to two decimals; it is wording help, not a bank-approved format.
# Roman numerals: 1-3999 only (no vinculum). Primes: deterministic Miller-Rabin for n < 2^64 (12 fixed bases), larger refused.
# prime_factors uses trial division then Pollard's rho: fine for any 64-bit number, refused above 2^64. convert_base: integers, bases 2-36, 2000 digits.
s = Server("number-words", "0.1.0")
LIMIT = 10 ** 36
U64 = 2 ** 64
ONES = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten", "eleven", "twelve", "thirteen", "fourteen",
        "fifteen", "sixteen", "seventeen", "eighteen", "nineteen"]
TENS = ["", "", "twenty", "thirty", "forty", "fifty", "sixty", "seventy", "eighty", "ninety"]
SCALES = ["", "thousand", "million", "billion", "trillion", "quadrillion", "quintillion", "sextillion", "septillion", "octillion", "nonillion", "decillion"]
CURRENCY = {"GBP": ("pound", "pounds", "penny", "pence"), "EUR": ("euro", "euros", "cent", "cents"), "USD": ("dollar", "dollars", "cent", "cents")}
ORD_IRREG = {"one": "first", "two": "second", "three": "third", "five": "fifth", "eight": "eighth", "nine": "ninth", "twelve": "twelfth"}
ROMAN = [(1000, "M"), (900, "CM"), (500, "D"), (400, "CD"), (100, "C"), (90, "XC"), (50, "L"), (40, "XL"), (10, "X"), (9, "IX"), (5, "V"), (4, "IV"), (1, "I")]
ROMAN_RE = re.compile(r"^M{0,3}(CM|CD|D?C{0,3})(XC|XL|L?X{0,3})(IX|IV|V?I{0,3})$")
WORD_UNITS = {w: i for i, w in enumerate(ONES)}
WORD_TENS = {w: i * 10 for i, w in enumerate(TENS) if w}
WORD_SCALES = {w: 3 * i for i, w in enumerate(SCALES) if w}
DIGIT_WORDS = {**{w: i for i, w in enumerate(ONES[:10])}, "oh": 0, "nought": 0}
SMALL_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)


def to_int(v, label="n", lo=None, hi=None):
    if isinstance(v, bool):
        raise ValueError(f"{label} must be a whole number")
    if isinstance(v, float):
        if v != int(v) or abs(v) > 2 ** 53:
            raise ValueError(f"{label} must be a whole number (pass big values as strings)")
        v = int(v)
    elif isinstance(v, str):
        t = v.strip()
        if not re.fullmatch(r"[+-]?\d{1,300}", t):
            raise ValueError(f"{label} must be a whole number, got {v!r}")
        v = int(t)
    elif not isinstance(v, int):
        raise ValueError(f"{label} must be a whole number")
    if lo is not None and v < lo or hi is not None and v > hi:
        raise ValueError(f"{label} must be between {lo} and {hi}")
    return v


def to_dec(v, label="number"):
    if isinstance(v, bool) or v is None:
        raise ValueError(f"{label} must be a number")
    if isinstance(v, float):
        v = repr(v)
    t = str(v).strip()
    if "," in t or "_" in t or " " in t:
        raise ValueError(f"{label}: give plain digits without separators (got {v!r})")
    try:
        d = Decimal(t)
    except Exception:
        raise ValueError(f"cannot read {v!r} as a number")
    if not d.is_finite() or abs(d.adjusted()) > 100:
        raise ValueError(f"{label} is out of range")
    return d


def out_int(v):
    return v if abs(v) <= 2 ** 53 else str(v)


def triple(g):
    h, r = divmod(g, 100)
    parts = []
    if h:
        parts.append(f"{ONES[h]} hundred")
    if r:
        if h:
            parts.append("and")
        parts.append(ONES[r] if r < 20 else TENS[r // 10] + (f"-{ONES[r % 10]}" if r % 10 else ""))
    return " ".join(parts)


def int_words(n):
    if n == 0:
        return "zero"
    if n >= LIMIT:
        raise ValueError("number too large (limit is below 10^36)")
    groups = []
    while n:
        n, g = divmod(n, 1000)
        groups.append(g)
    parts = []
    for i in range(len(groups) - 1, -1, -1):
        g = groups[i]
        if not g:
            continue
        if i == 0 and g < 100 and len(groups) > 1:
            parts.append("and")
        parts.append((triple(g) + " " + SCALES[i]).strip())
    return " ".join(parts)


@s.tool("to_words", "Number to English words, British style ('one hundred and five', 'one thousand and one', 'minus', decimals as 'point three one'). "
        "cheque=true gives amount-in-words for a cheque ('One hundred and five pounds and fifty pence only'); currency GBP, EUR or USD.",
        {"number": {"type": ["number", "string"], "description": "pass very large numbers as strings"}, "cheque": {"type": "boolean"},
         "currency": {"type": "string", "enum": ["GBP", "EUR", "USD"]}}, ["number"])
def to_words(number, cheque=False, currency="GBP"):
    d = to_dec(number)
    if cheque:
        if currency not in CURRENCY:
            raise ValueError("currency must be GBP, EUR or USD")
        if d < 0:
            raise ValueError("a cheque amount cannot be negative")
        if d != d.quantize(Decimal("0.01")):
            raise ValueError("cheque amounts may have at most 2 decimal places")
        whole, minor = divmod(int(d * 100), 100)
        one_m, many_m, one_s, many_s = CURRENCY[currency]
        if whole >= LIMIT:
            raise ValueError("amount too large")
        parts = []
        if whole or not minor:
            parts.append(f"{int_words(whole)} {one_m if whole == 1 else many_m}")
        if minor:
            parts.append(f"{int_words(minor)} {one_s if minor == 1 else many_s}")
        text = " and ".join(parts) + " only"
        return {"amount": f"{whole}.{minor:02d}", "currency": currency, "words": text[0].upper() + text[1:],
                "note": "Wording help only; banks may require their own format. Always check against the figures."}
    sign, d = ("minus " if d < 0 else ""), abs(d)
    text = format(d, "f")
    whole, _, frac = text.partition(".")
    frac = frac.rstrip("0") if "." in text else ""
    if len(frac) > 30:
        raise ValueError("too many decimal places (limit 30)")
    words = int_words(int(whole))
    if frac:
        words += " point " + " ".join(ONES[int(c)] for c in frac)
    if sign and words == "zero":
        sign = ""
    return {"number": number if isinstance(number, str) else str(number), "words": sign + words}


@s.tool("from_words", "Parse English number words ('minus one hundred and five', 'twelve hundred', 'three point one four') into a number. "
        "Rejects malformed phrases such as 'one two' or 'thousand one million'. Cardinals only (not 'first', 'second').",
        {"text": {"type": "string"}}, ["text"])
def from_words(text):
    if not isinstance(text, str) or not text.strip():
        raise ValueError("text must be a non-empty string")
    if len(text) > 2000:
        raise ValueError("text too long")
    toks = [t for t in re.split(r"[\s,\-]+", text.lower().strip()) if t]
    neg = False
    if toks and toks[0] in ("minus", "negative"):
        neg, toks = True, toks[1:]
    if not toks:
        raise ValueError("no number words found")
    frac_digits = None
    if "point" in toks:
        i = toks.index("point")
        toks, ftoks = toks[:i], toks[i + 1:]
        if not ftoks or any(t not in DIGIT_WORDS for t in ftoks):
            raise ValueError("after 'point' only digit words (zero to nine) are allowed")
        frac_digits = "".join(str(DIGIT_WORDS[t]) for t in ftoks)
    if toks and (toks[0] == "and" or toks[-1] == "and"):
        raise ValueError("'and' cannot start or end a number")
    toks = [t for t in toks if t != "and"]
    total, group, last_exp = 0, 0, None
    if not toks and frac_digits is None:
        raise ValueError("no number words found")
    for i, w in enumerate(toks):
        nxt = toks[i + 1] if i + 1 < len(toks) else None
        if w in ("a", "an") and i == 0 and (nxt == "hundred" or nxt in WORD_SCALES):
            group = 1
        elif w in WORD_UNITS or w in WORD_TENS:
            v = WORD_UNITS.get(w, WORD_TENS.get(w))
            sub = group % 100
            ok = sub == 0 or (1 <= v <= 9 and sub >= 20 and sub % 10 == 0)
            if not ok or (v == 0 and len(toks) > 1):
                raise ValueError(f"unexpected '{w}' in {text!r}")
            group += v
        elif w == "hundred":
            if not 1 <= group <= 99:  # 'twelve hundred' is accepted as 1200
                raise ValueError(f"'hundred' must follow a number from one to ninety-nine in {text!r}")
            group *= 100
        elif w in WORD_SCALES:
            e = WORD_SCALES[w]
            if group == 0 or group >= 1000 or (last_exp is not None and e >= last_exp):
                raise ValueError(f"'{w}' is out of place in {text!r}")
            total += group * 10 ** e
            group, last_exp = 0, e
        else:
            raise ValueError(f"unknown word '{w}'")
    if group >= 1000 and (last_exp is not None or group >= 10000):
        raise ValueError(f"malformed number {text!r}")
    total += group
    value = f"{'-' if neg and (total or frac_digits) else ''}{total}" + (f".{frac_digits}" if frac_digits else "")
    return {"text": text, "value": value, "number": (float(value) if frac_digits else out_int(int(value)))}


@s.tool("to_roman", "Integer 1-3999 to a Roman numeral.", {"number": {"type": ["integer", "string"]}}, ["number"])
def to_roman(number):
    n = to_int(number, "number", 1, 3999)
    out, left = "", n
    for v, sym in ROMAN:
        while left >= v:
            out, left = out + sym, left - v
    return {"number": n, "roman": out}


@s.tool("from_roman", "Roman numeral to integer, strictly validated (rejects IIII, VX, IC, mixed junk). Accepts upper or lower case, 1-3999.",
        {"roman": {"type": "string"}}, ["roman"])
def from_roman(roman):
    if not isinstance(roman, str):
        raise ValueError("roman must be a string")
    r = roman.strip().upper()
    if not r or not ROMAN_RE.match(r):
        raise ValueError(f"{roman!r} is not a valid Roman numeral (standard form, 1-3999)")
    vals = {"I": 1, "V": 5, "X": 10, "L": 50, "C": 100, "D": 500, "M": 1000}
    total = 0
    for i, ch in enumerate(r):
        v = vals[ch]
        total += -v if i + 1 < len(r) and vals[r[i + 1]] > v else v
    return {"roman": r, "number": total}


@s.tool("ordinal", "Ordinal for a non-negative whole number: suffix form (21st) and words (twenty-first). Handles 11th/12th/13th.",
        {"number": {"type": ["integer", "string"]}}, ["number"])
def ordinal(number):
    n = to_int(number, "number", 0, LIMIT - 1)
    suffix = "th" if 10 <= n % 100 <= 20 else {1: "st", 2: "nd", 3: "rd"}.get(n % 10, "th")
    words = "zeroth" if n == 0 else int_words(n)
    if n:
        head, sep, last = words.rpartition("-")
        if not sep:
            head, sep, last = words.rpartition(" ")
        if last in ORD_IRREG:
            last = ORD_IRREG[last]
        elif last.endswith("y"):
            last = last[:-1] + "ieth"
        else:
            last += "th"
        words = head + sep + last
    return {"number": out_int(n), "ordinal": f"{n}{suffix}", "words": words}


@s.tool("format_number", "Format a number with digit grouping and fixed decimals. grouping: western (1,234,567), indian (12,34,567), none. "
        "Rounds half-up by default (rounding='half_even' for banker's). Exact decimal arithmetic; give big values as strings.",
        {"number": {"type": ["number", "string"]}, "decimals": {"type": "integer"}, "grouping": {"type": "string", "enum": ["western", "indian", "none"]},
         "group_separator": {"type": "string"}, "decimal_separator": {"type": "string"}, "rounding": {"type": "string", "enum": ["half_up", "half_even"]}},
        ["number"])
def format_number(number, decimals=None, grouping="western", group_separator=",", decimal_separator=".", rounding="half_up"):
    d = to_dec(number)
    if grouping not in ("western", "indian", "none"):
        raise ValueError("grouping must be western, indian or none")
    if rounding not in ("half_up", "half_even"):
        raise ValueError("rounding must be half_up or half_even")
    if not isinstance(group_separator, str) or not isinstance(decimal_separator, str) or len(group_separator) > 3 or not 1 <= len(decimal_separator) <= 3:
        raise ValueError("separators must be short strings")
    if group_separator == decimal_separator and grouping != "none":
        raise ValueError("group and decimal separators must differ")
    if decimals is not None:
        if isinstance(decimals, bool) or not isinstance(decimals, int) or not 0 <= decimals <= 100:
            raise ValueError("decimals must be a whole number from 0 to 100")
        with localcontext() as ctx:
            ctx.prec = 400
            d = d.quantize(Decimal(1).scaleb(-decimals), rounding=ROUND_HALF_UP if rounding == "half_up" else ROUND_HALF_EVEN)
    neg = d < 0
    whole, _, frac = format(abs(d), "f").partition(".")
    if grouping == "western":
        whole = f"{int(whole):,}".replace(",", group_separator)
    elif grouping == "indian" and len(whole) > 3:
        head, tail = whole[:-3], whole[-3:]
        pieces = []
        while len(head) > 2:
            pieces.insert(0, head[-2:])
            head = head[:-2]
        if head:
            pieces.insert(0, head)
        whole = group_separator.join(pieces + [tail])
    res = whole + (decimal_separator + frac if frac else "")
    if neg and any(c in "123456789" for c in whole + frac):
        res = "-" + res
    return {"formatted": res}


@s.tool("convert_base", "Convert an integer written in one base (2-36) to another. Digits 0-9 then a-z; optional sign; matching 0b/0o/0x prefix allowed. "
        "Up to 2000 digits.", {"value": {"type": "string"}, "from_base": {"type": "integer"}, "to_base": {"type": "integer"}}, ["value", "from_base", "to_base"])
def convert_base(value, from_base, to_base):
    fb, tb = to_int(from_base, "from_base", 2, 36), to_int(to_base, "to_base", 2, 36)
    v = str(value).strip().lower() if not isinstance(value, bool) else ""
    neg = v.startswith("-")
    v = v.lstrip("+-")
    for pre, b in (("0b", 2), ("0o", 8), ("0x", 16)):
        if v.startswith(pre) and fb == b:
            v = v[2:]
    if not v or len(v) > 2000:
        raise ValueError("value must be 1-2000 digits")
    alphabet = "0123456789abcdefghijklmnopqrstuvwxyz"
    n = 0
    for ch in v:
        k = alphabet.find(ch)
        if k < 0 or k >= fb:
            raise ValueError(f"'{ch}' is not a valid base-{fb} digit")
        n = n * fb + k
    out, m = [], n
    while m:
        m, r = divmod(m, tb)
        out.append(alphabet[r])
    return {"input": value, "from_base": fb, "to_base": tb, "result": ("-" if neg and n else "") + ("".join(reversed(out)) or "0"), "decimal": str(n if not neg else -n)}


def is_prime_int(n):
    if n < 2:
        return False
    for p in SMALL_PRIMES:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in SMALL_PRIMES:  # these 12 bases are a proven deterministic set for every n < 3.3e24, so for all 64-bit n
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def rho(n):
    if n % 2 == 0:
        return 2
    c = 1
    while True:
        x = y = 2
        d = 1
        while d == 1:
            x = (x * x + c) % n
            y = (y * y + c) % n
            y = (y * y + c) % n
            d = math.gcd(abs(x - y), n)
        if d != n:
            return d
        c += 1


def factor(n):
    out = {}
    for p in range(2, 1000):
        while n % p == 0:
            out[p] = out.get(p, 0) + 1
            n //= p
    stack = [n] if n > 1 else []
    while stack:
        m = stack.pop()
        if m == 1:
            continue
        if is_prime_int(m):
            out[m] = out.get(m, 0) + 1
            continue
        r = math.isqrt(m)
        if r * r == m:
            stack += [r, r]
            continue
        d = rho(m)
        stack += [d, m // d]
    return dict(sorted(out.items()))


@s.tool("is_prime", "Deterministic primality test for integers below 2^64 (about 1.8e19). Larger inputs are refused rather than guessed.",
        {"number": {"type": ["integer", "string"]}}, ["number"])
def is_prime(number):
    n = to_int(number, "number")
    if n >= U64:
        raise ValueError("this tool is only deterministic below 2^64 (18446744073709551616)")
    return {"number": out_int(n), "is_prime": is_prime_int(n), "note": "numbers below 2 are not prime" if n < 2 else "deterministic Miller-Rabin, exact for this range"}


@s.tool("prime_factors", "Prime factorisation of an integer from 2 to below 2^64, as prime/exponent pairs and a readable product.",
        {"number": {"type": ["integer", "string"]}}, ["number"])
def prime_factors(number):
    n = to_int(number, "number")
    if n < 2:
        raise ValueError("number must be 2 or more (1 has no prime factors)")
    if n >= U64:
        raise ValueError("limited to numbers below 2^64")
    f = factor(n)
    return {"number": out_int(n), "is_prime": len(f) == 1 and list(f.values())[0] == 1,
            "factors": [{"prime": out_int(p), "exponent": e} for p, e in f.items()],
            "product": " x ".join(f"{p}^{e}" if e > 1 else str(p) for p, e in f.items())}


@s.tool("gcd_lcm", "Greatest common divisor and least common multiple of 2-50 integers (each up to 30 digits; signs ignored; any zero makes the LCM 0).",
        {"numbers": {"type": "array", "items": {"type": ["integer", "string"]}}}, ["numbers"])
def gcd_lcm(numbers):
    if not isinstance(numbers, list) or not 2 <= len(numbers) <= 50:
        raise ValueError("give a list of 2 to 50 integers")
    ns = [abs(to_int(x, f"numbers[{i}]", -10 ** 30, 10 ** 30)) for i, x in enumerate(numbers)]
    g = math.gcd(*ns)
    l = math.lcm(*ns)
    return {"numbers": [out_int(x) for x in ns], "gcd": out_int(g), "lcm": out_int(l), "coprime": g == 1}


if __name__ == "__main__":
    s.run()
