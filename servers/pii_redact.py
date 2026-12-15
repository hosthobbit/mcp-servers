#!/usr/bin/env python3
"""MCP server: detect and redact personal data (emails, phones, NI numbers, cards, IBANs, postcodes, IPs, dates of birth) in text, offline."""
import datetime, hashlib, hmac, ipaddress, os, re, secrets, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server

# HONEST LIMITS: pattern-based detection only. It will miss names, addresses, free-text identifiers, obfuscated values
# ("john at example dot com"), and values split across lines; it will also have false positives (a 10-digit number may look
# like a phone). It is a safety net, not a compliance guarantee: have a human check anything going outside your control.
# Redaction never returns the original values; report_only returns counts only. Hash mode uses an HMAC with a salt that is
# random per server process and never exposed, so hashes are consistent within a session but cannot be reversed or matched later.
s = Server("pii-redact", "0.1.0")
MAX_CHARS = 500_000
_SALT = secrets.token_bytes(32)
TYPES = ["email", "iban", "card", "ni_number", "ipv6", "ipv4", "date_of_birth", "phone", "uk_postcode"]  # also the priority order

# IBAN lengths by country (ISO 13616 registry, a common subset); other countries accept 15-34 if mod-97 passes.
IBAN_LEN = {"GB": 22, "DE": 22, "FR": 27, "ES": 24, "IT": 27, "NL": 18, "IE": 22, "BE": 16, "PT": 25, "CH": 21, "AT": 20,
            "SE": 24, "DK": 18, "NO": 15, "FI": 18, "PL": 28, "LU": 20, "GR": 27, "CZ": 24}

EMAIL = re.compile(r"(?<![\w.+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*\.[A-Za-z]{2,}")
NI = re.compile(r"(?<![A-Za-z0-9])(?!BG|GB|NK|KN|TN|NT|ZZ)[A-CEGHJ-PR-TW-Z][A-CEGHJ-NPR-TW-Z](?:\s?\d{2}){3}\s?[A-D](?![A-Za-z0-9])", re.I)
CARD = re.compile(r"(?<![\d-])\d(?:[ -]?\d){12,18}(?![\d-])")
IBAN = re.compile(r"(?<![A-Za-z0-9])[A-Z]{2}\d{2}(?: ?[A-Z0-9]{1,4}){3,8}(?![A-Za-z0-9])")
POSTCODE = re.compile(r"(?<![A-Za-z0-9])[A-Z]{1,2}\d[A-Z\d]?\s?\d[A-Z]{2}(?![A-Za-z0-9])", re.I)
IPV4 = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d]|\.\d)")
IPV6 = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![\w:])")
PHONE = re.compile(r"(?<![\w.])(?:\+|00)?\(?\d[\d \t().-]{7,19}\d(?![\w])")
MONTHS = "jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?"
DATE = re.compile(r"(?<![\d/.-])(?:\d{1,2}[/.-]\d{1,2}[/.-](?:19|20)\d{2}|(?:19|20)\d{2}[/.-]\d{1,2}[/.-]\d{1,2}|"
                  r"\d{1,2}(?:st|nd|rd|th)?\s+(?:" + MONTHS + r")\.?,?\s+(?:19|20)\d{2}|(?:" + MONTHS + r")\.?\s+\d{1,2}(?:st|nd|rd|th)?,?\s+(?:19|20)\d{2})(?![\d])", re.I)
DOB_CONTEXT = re.compile(r"(?:\bdob\b|d\.o\.b|date\s+of\s+birth|birth\s*date|birthday|\bborn\b|\bb\.?\s*:)", re.I)


def luhn(digits):
    tot = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d *= 2
            if d > 9:
                d -= 9
        tot += d
    return tot % 10 == 0


def iban_ok(compact):
    if not 15 <= len(compact) <= 34 or not re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]+", compact):
        return False
    want = IBAN_LEN.get(compact[:2])
    if want and want != len(compact):
        return False
    rearranged = compact[4:] + compact[:4]
    return int("".join(str(int(c, 36)) for c in rearranged)) % 97 == 1


def _valid_date(m):
    txt = m.group(0)
    nums = [int(n) for n in re.findall(r"\d+", txt)]
    try:
        if re.match(r"(?:19|20)\d{2}[/.-]", txt):
            y = nums[0]
            datetime.date(y, nums[1], nums[2])
        elif re.match(r"\d{1,2}[/.-]\d{1,2}[/.-]", txt):
            y = nums[2]
            try:
                datetime.date(y, nums[1], nums[0])  # day first (UK)
            except ValueError:
                datetime.date(y, nums[0], nums[1])  # month first
        else:
            y = nums[-1]
            if not 1 <= nums[0] <= 31 and not 1 <= (nums[1] if len(nums) > 2 else 1) <= 31:
                return False
        return 1900 <= y <= datetime.date.today().year
    except (ValueError, IndexError):
        return False


def find_all(text, types, dates="context"):
    """Return non-overlapping [(start, end, type)] sorted by position."""
    cands = []
    def add(a, b, t): cands.append((a, b, t))
    if "email" in types:
        for m in EMAIL.finditer(text): add(m.start(), m.end(), "email")
    if "iban" in types:
        for m in IBAN.finditer(text):
            groups = [(g.start(), g.end()) for g in re.finditer(r"[A-Z0-9]+", m.group(0))]
            for k in range(len(groups), 0, -1):
                chunk = m.group(0)[:groups[k - 1][1]]
                if iban_ok(chunk.replace(" ", "")):
                    add(m.start(), m.start() + groups[k - 1][1], "iban")
                    break
    if "card" in types:
        for m in CARD.finditer(text):
            digits = re.sub(r"\D", "", m.group(0))
            if 13 <= len(digits) <= 19 and luhn(digits) and len(set(digits)) > 1:
                add(m.start(), m.end(), "card")
    if "ni_number" in types:
        for m in NI.finditer(text): add(m.start(), m.end(), "ni_number")
    if "ipv6" in types:
        for m in IPV6.finditer(text):
            v = m.group(0)
            if v.strip(":") and (v.count(":") >= 7 or "::" in v):
                try:
                    ipaddress.IPv6Address(v)
                    add(m.start(), m.end(), "ipv6")
                except ValueError:
                    pass
    if "ipv4" in types:
        for m in IPV4.finditer(text): add(m.start(), m.end(), "ipv4")
    if "date_of_birth" in types and dates != "off":
        for m in DATE.finditer(text):
            if not _valid_date(m):
                continue
            if dates == "context" and not DOB_CONTEXT.search(text[max(0, m.start() - 40):m.start()]):
                continue
            add(m.start(), m.end(), "date_of_birth")
    if "phone" in types:
        for m in PHONE.finditer(text):
            raw = m.group(0)
            digits = re.sub(r"\D", "", raw)
            intl = raw.startswith("+") or raw.startswith("00")
            if intl:
                ok = 9 <= len(digits) - (2 if raw.startswith("00") else 0) <= 15
            elif digits.startswith("0"):
                ok = len(digits) in (10, 11)
            else:
                ok = False
            if ok and not re.search(r"\.\d+\.\d+\.\d+", raw):
                add(m.start(), m.end(), "phone")
    if "uk_postcode" in types:
        for m in POSTCODE.finditer(text): add(m.start(), m.end(), "uk_postcode")
    prio = {t: i for i, t in enumerate(TYPES)}
    cands.sort(key=lambda c: (prio[c[2]], c[0]))
    taken, chosen = [], []
    for a, b, t in cands:
        if all(b <= x or a >= y for x, y, _ in taken):
            taken.append((a, b, t))
            chosen.append((a, b, t))
    return sorted(chosen)


def _check(text, types, mode, dates):
    if not isinstance(text, str):
        raise ValueError("text must be a string")
    if len(text) > MAX_CHARS:
        raise ValueError(f"text too long (limit {MAX_CHARS} characters)")
    if types is None:
        types = TYPES
    if not isinstance(types, list) or not types:
        raise ValueError("types must be a non-empty array")
    bad = [t for t in types if t not in TYPES]
    if bad:
        raise ValueError(f"unknown type(s): {', '.join(map(str, bad))}; choose from {', '.join(TYPES)}")
    if mode not in ("mask", "label", "hash"):
        raise ValueError("mode must be mask, label or hash")
    if dates not in ("context", "all", "off"):
        raise ValueError("dates must be context, all or off")
    return set(types)


def _counts(found):
    c = {}
    for _, _, t in found:
        c[t] = c.get(t, 0) + 1
    return c


@s.tool("redact_pii",
        "Redact personal data in text. Types: email, phone (UK and international), ni_number, card (Luhn-checked), iban (mod-97), uk_postcode, ipv4, ipv6, "
        "date_of_birth (by default only dates that follow words like DOB/born/date of birth; dates='all' redacts every plausible date). "
        "mode: mask (asterisks), label ([EMAIL_1], same value gets the same number), hash ([EMAIL:3fa9c1d2], salted per session). Original values are never returned. "
        "Pattern-based: misses names and addresses; check the result.",
        {"text": {"type": "string"}, "mode": {"type": "string", "enum": ["mask", "label", "hash"]},
         "types": {"type": "array", "items": {"type": "string"}, "description": "default all"},
         "dates": {"type": "string", "enum": ["context", "all", "off"]}}, ["text"])
def redact_pii(text, mode="label", types=None, dates="context"):
    tset = _check(text, types, mode, dates)
    found = find_all(text, tset, dates)
    out, pos, seen = [], 0, {}
    for a, b, t in found:
        out.append(text[pos:a])
        val = re.sub(r"[\s-]", "", text[a:b]).lower() if t != "email" else text[a:b].lower()
        if mode == "mask":
            out.append("*" * (b - a))
        elif mode == "label":
            n = seen.setdefault((t, val), sum(1 for k in seen if k[0] == t) + 1)
            out.append(f"[{t.upper()}_{n}]")
        else:
            out.append(f"[{t.upper()}:{hmac.new(_SALT, (t + ':' + val).encode(), hashlib.sha256).hexdigest()[:8]}]")
        pos = b
    out.append(text[pos:])
    return {"redacted_text": "".join(out), "counts": _counts(found), "total": len(found), "mode": mode,
            "note": "Pattern-based redaction: names, street addresses and obfuscated values are NOT detected. Review before sharing."}


@s.tool("pii_report",
        "Report-only: count how many of each kind of personal data appear in text, without returning any values or positions.",
        {"text": {"type": "string"}, "types": {"type": "array", "items": {"type": "string"}},
         "dates": {"type": "string", "enum": ["context", "all", "off"]}}, ["text"])
def pii_report(text, types=None, dates="context"):
    tset = _check(text, types, "mask", dates)
    found = find_all(text, tset, dates)
    return {"counts": _counts(found), "total": len(found), "clean": not found,
            "note": "Counts only. 'clean' means no pattern matched, not that the text is free of personal data (names and addresses are not detected)."}


if __name__ == "__main__":
    s.run()
