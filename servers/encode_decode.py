#!/usr/bin/env python3
"""MCP server: encode/decode text (base64, base32, url, hex, html entities, punycode, rot13, ascii85), decode JWTs WITHOUT verifying them, inspect Unicode and parse data: URIs.

Limits: inputs capped at 1 MB; text is treated as UTF-8; punycode uses Python's IDNA 2003 codec (not the newer
IDNA 2008 rules); jwt_decode only reads the token, it does NOT check the signature, issuer, audience or expiry
policy, so never trust its output for security decisions (JWE encrypted tokens cannot be read); unicode_inspect's
look-alike table is a small hand-made list, not the full Unicode confusables data; nothing here is encryption."""
import base64, binascii, codecs, datetime, html, json, os, re, sys, unicodedata
import urllib.parse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server

s = Server("encode-decode", "0.1.0")
MAX_IN = 1024 * 1024
PREVIEW = 4000
SCHEMES = ["base64", "base64url", "base32", "base85", "ascii85", "url", "url_form", "hex", "html", "punycode", "rot13"]


def _b64pad(t):
    t = re.sub(r"\s+", "", t)
    return t + "=" * (-len(t) % 4)


def _result(raw):
    """Describe decoded bytes: text if valid UTF-8, else hex preview."""
    try:
        txt = raw.decode("utf-8")
        if all(c.isprintable() or c in "\n\r\t" for c in txt):
            return {"text": txt[:PREVIEW], "truncated": len(txt) > PREVIEW, "bytes": len(raw)}
    except UnicodeDecodeError:
        pass
    return {"binary": True, "bytes": len(raw), "hex_preview": raw[:64].hex(), "truncated": len(raw) > 64,
            "note": "Not valid printable UTF-8; shown as hex."}


def encode_text(scheme, t):
    b = t.encode("utf-8")
    if scheme == "base64":
        return base64.b64encode(b).decode()
    if scheme == "base64url":
        return base64.urlsafe_b64encode(b).decode().rstrip("=")
    if scheme == "base32":
        return base64.b32encode(b).decode()
    if scheme == "base85":
        return base64.b85encode(b).decode()
    if scheme == "ascii85":
        return base64.a85encode(b).decode()
    if scheme == "url":
        return urllib.parse.quote(t, safe="")
    if scheme == "url_form":
        return urllib.parse.quote_plus(t)
    if scheme == "hex":
        return b.hex()
    if scheme == "html":
        return html.escape(t, quote=True)
    if scheme == "punycode":
        try:
            return ".".join(x.encode("idna").decode("ascii") if x else "" for x in t.split("."))
        except UnicodeError as e:
            raise ValueError(f"cannot punycode-encode: {e}")
    if scheme == "rot13":
        return codecs.encode(t, "rot_13")
    raise ValueError(f"unknown scheme {scheme!r}; choose from {', '.join(SCHEMES)}")


def decode_text(scheme, t):
    try:
        if scheme in ("base64", "base64url"):
            if re.search(r"[-_]", t) or scheme == "base64url":
                raw = base64.b64decode(_b64pad(t), altchars=b"-_", validate=True)
            else:
                raw = base64.b64decode(_b64pad(t), validate=True)
            return _result(raw)
        if scheme == "base32":
            return _result(base64.b32decode(_b64pad(t.upper().replace(" ", "")) if len(re.sub(r"\s", "", t)) % 8 == 0 else re.sub(r"\s", "", t).upper() + "=" * (-len(re.sub(r"\s", "", t)) % 8)))
        if scheme == "base85":
            return _result(base64.b85decode(t.strip()))
        if scheme == "ascii85":
            return _result(base64.a85decode(t.strip()))
        if scheme in ("url", "url_form"):
            fn = urllib.parse.unquote_plus if scheme == "url_form" else urllib.parse.unquote
            return {"text": fn(t, errors="strict")[:PREVIEW]}
        if scheme == "hex":
            h = re.sub(r"(0x|[\s:,\-])", "", t, flags=re.I)
            return _result(bytes.fromhex(h))
        if scheme == "html":
            return {"text": html.unescape(t)[:PREVIEW]}
        if scheme == "punycode":
            return {"text": ".".join(x.encode("ascii").decode("idna") if x else "" for x in t.split("."))}
        if scheme == "rot13":
            return {"text": codecs.decode(t, "rot_13")}
    except (binascii.Error, ValueError, UnicodeError) as e:
        raise ValueError(f"not valid {scheme} input: {e}")
    raise ValueError(f"unknown scheme {scheme!r}; choose from {', '.join(SCHEMES)}")


def _check(t, label="text"):
    if not isinstance(t, str):
        raise ValueError(f"{label} must be a string")
    if len(t) > MAX_IN:
        raise ValueError(f"{label} too large (limit {MAX_IN} characters)")


def _b64json(part, name):
    try:
        raw = base64.b64decode(_b64pad(part), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        raise ValueError(f"{name} is not valid base64url")
    try:
        return json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeError):
        return {"_not_json": raw[:200].decode("utf-8", "replace")}


def jwt_decode(token):
    tok = token.strip()
    if tok.lower().startswith("bearer "):
        tok = tok[7:].strip()
    if len(tok) > 16384:
        raise ValueError("token too long")
    parts = tok.split(".")
    if len(parts) == 5:
        raise ValueError("this looks like an encrypted JWE (5 parts); its contents cannot be read without the key")
    if len(parts) != 3:
        raise ValueError(f"a JWT has 3 dot-separated parts; found {len(parts)}")
    header, payload = _b64json(parts[0], "header"), _b64json(parts[1], "payload")
    out = {"WARNING": "SIGNATURE NOT VERIFIED. This only decodes the token; anyone can forge these contents. Treat everything as untrusted input.",
           "header": header, "payload": payload, "signature_present": bool(parts[2]), "signature_base64url": parts[2][:80]}
    warns = []
    if isinstance(header, dict):
        alg = str(header.get("alg", ""))
        if alg.lower() == "none" or not parts[2]:
            warns.append("alg is 'none' or the signature is empty: this token is unsigned")
        out["algorithm"] = alg
    if isinstance(payload, dict):
        now = datetime.datetime.now(datetime.timezone.utc)
        times = {}
        for k in ("iat", "nbf", "exp"):
            v = payload.get(k)
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                try:
                    dt = datetime.datetime.fromtimestamp(v, datetime.timezone.utc)
                except (OverflowError, OSError, ValueError):
                    warns.append(f"{k} is not a sensible timestamp")
                    continue
                times[k] = dt.isoformat()
                if k == "exp":
                    out["expired_by_this_computers_clock"] = dt < now
        if times:
            out["times_utc"] = times
    out["warnings"] = warns
    return out


INVIS_CATS = {"Cf", "Cc", "Cs", "Co", "Cn", "Zl", "Zp"}
CONFUSABLES = {  # lookalike -> ASCII it imitates (small hand-picked list)
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ј": "j", "ѕ": "s", "һ": "h", "ԁ": "d", "ɡ": "g",
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C", "Т": "T", "Х": "X", "І": "I",
    "ο": "o", "ν": "v", "α": "a", "ε": "e", "ι": "i", "κ": "k", "ρ": "p", "τ": "t", "υ": "u", "Ο": "O", "Α": "A", "Β": "B", "Ε": "E",
    "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
    "ǀ": "l", "Ι": "I", "ⅼ": "l", "‐": "-", "‑": "-", "‒": "-", "–": "-", "—": "-", "−": "-", "’": "'", "‘": "'", "“": '"', "”": '"',
    "․": ".", "‚": ",", "∕": "/", "⁄": "/", "：": ":", "ｌ": "l", "０": "0", "Ｏ": "O"}


def _script(ch):
    if not ch.isalpha():
        return None
    try:
        return unicodedata.name(ch).split()[0]
    except ValueError:
        return "UNKNOWN"


def unicode_inspect(t, limit=300):
    chars = []
    flagged = {"invisible": 0, "confusable": 0, "non_ascii": 0}
    for i, ch in enumerate(t):
        cp, cat = ord(ch), unicodedata.category(ch)
        name = unicodedata.name(ch, "<unnamed>")
        flags = []
        if (cat in INVIS_CATS and ch not in "\n\t\r") or (cat == "Zs" and ch != " ") or 0xFE00 <= cp <= 0xFE0F or 0xE0000 <= cp <= 0xE007F or ch in "​⁠᠎﻿­ㅤᅟᅠ":
            flags.append("invisible")
            flagged["invisible"] += 1
        if 0x202A <= cp <= 0x202E or 0x2066 <= cp <= 0x2069 or ch in "‎‏؜":
            flags.append("bidi-control (can disguise text order)")
        if ch in CONFUSABLES:
            flags.append(f"looks like ASCII {CONFUSABLES[ch]!r}")
            flagged["confusable"] += 1
        if cp > 127:
            flagged["non_ascii"] += 1
        if i < limit:
            e = {"index": i, "char": ch if ch.isprintable() and cat != "Zs" else repr(ch), "code_point": f"U+{cp:04X}", "name": name, "category": cat}
            if cp > 127:
                e["utf8"] = ch.encode("utf-8").hex(" ")
            if flags:
                e["flags"] = flags
            chars.append(e)
    mixed = []
    for w in re.findall(r"\w+", t):
        sc = {x for x in map(_script, w) if x}
        if len(sc) > 1:
            mixed.append({"word": w[:40], "scripts": sorted(sc)})
    norm = unicodedata.normalize("NFKC", t)
    res = {"length_code_points": len(t), "utf8_bytes": len(t.encode("utf-8", "surrogatepass")), **flagged,
           "mixed_script_words": mixed[:20], "nfkc_differs": norm != t,
           "characters": chars, "truncated": len(t) > limit}
    if norm != t:
        res["nfkc_form"] = norm[:200]
    res["verdict"] = ("suspicious: " if (flagged["invisible"] or mixed or flagged["confusable"]) else "no hidden or look-alike characters found") + \
        ", ".join(k for k, v in (("invisible characters", flagged["invisible"]), ("look-alike characters", flagged["confusable"]), ("mixed-script words", len(mixed))) if v)
    return res


DATA_RX = re.compile(r"^data:([^,]*?),(.*)$", re.S | re.I)
MAGIC = [(b"\x89PNG\r\n\x1a\n", "image/png"), (b"\xff\xd8\xff", "image/jpeg"), (b"GIF8", "image/gif"), (b"%PDF", "application/pdf"),
         (b"PK\x03\x04", "application/zip"), (b"RIFF", "RIFF container (webp/wav/avi)")]


def parse_data_uri(uri):
    u = uri.strip()
    if len(u) > 4 * MAX_IN:
        raise ValueError("data URI too large")
    m = DATA_RX.match(u)
    if not m:
        raise ValueError("not a data: URI (expected data:[<mediatype>][;base64],<data>)")
    meta, body = m.groups()
    parts = [p for p in meta.split(";")] if meta else []
    is_b64 = bool(parts) and parts[-1].lower() == "base64"
    if is_b64:
        parts = parts[:-1]
    mediatype = parts[0].strip() if parts and "=" not in parts[0] else "text/plain"
    params = dict(p.split("=", 1) for p in (parts[1:] if parts and "=" not in parts[0] else parts) if "=" in p)
    try:
        raw = base64.b64decode(_b64pad(urllib.parse.unquote(body))) if is_b64 else urllib.parse.unquote_to_bytes(body)
    except (binascii.Error, ValueError) as e:
        raise ValueError(f"cannot decode data: {e}")
    out = {"media_type": mediatype or "text/plain", "parameters": params, "base64": is_b64, "bytes": len(raw), **{k: v for k, v in _result(raw).items() if k != "bytes"}}
    for sig, name in MAGIC:
        if raw.startswith(sig):
            out["sniffed_type"] = name
            if mediatype and "/" in name and mediatype.lower() != name:
                out["warning"] = f"declared type {mediatype!r} but content looks like {name}"
    if "svg" in mediatype.lower() or b"<script" in raw[:100000].lower():
        out["security_note"] = "SVG/HTML data can contain scripts; do not render untrusted content."
    return out


SC = {"type": "string", "enum": SCHEMES}


@s.tool("encode", f"Encode text (UTF-8) with one scheme: {', '.join(SCHEMES)}. url is percent-encoding of everything unsafe; url_form uses + for spaces; punycode is per-label IDNA for domain names; rot13 is not encryption.",
        {"scheme": SC, "text": {"type": "string"}}, ["scheme", "text"])
def encode(scheme, text):
    _check(text)
    return encode_text(scheme, text)


@s.tool("decode", "Decode with one scheme (same list as encode). Tolerates whitespace and missing base64 padding. Returns text if the bytes are printable UTF-8, otherwise a hex preview.",
        {"scheme": SC, "text": {"type": "string"}}, ["scheme", "text"])
def decode(scheme, text):
    _check(text)
    return decode_text(scheme, text)


@s.tool("jwt_decode", "Decode a JWT's header and payload and convert exp/iat/nbf to dates. DOES NOT VERIFY THE SIGNATURE, so the contents are untrusted. Nothing is redacted: tokens can hold personal data.",
        {"token": {"type": "string"}}, ["token"])
def jwt_decode_tool(token):
    _check(token, "token")
    return jwt_decode(token)


@s.tool("unicode_inspect", "List each character's code point, name and category, and flag invisible/bidi characters, look-alikes of ASCII letters and mixed-script words (spoofing, hidden text). First 300 characters are itemised.",
        {"text": {"type": "string"}}, ["text"])
def unicode_inspect_tool(text):
    _check(text)
    return unicode_inspect(text)


@s.tool("parse_data_uri", "Parse a data: URI: media type, parameters, base64 or not, decoded size, a text preview or hex head, and a content-type sniff. Does not fetch anything.",
        {"uri": {"type": "string"}}, ["uri"])
def parse_data_uri_tool(uri):
    _check(uri, "uri")
    return parse_data_uri(uri)


if __name__ == "__main__":
    s.run()
