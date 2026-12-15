#!/usr/bin/env python3
"""MCP server: hashes, HMAC, constant-time compare, UUIDv4/v7, ULID, random tokens, CRC32 and streamed file hashing.

Limits: MD5 and SHA-1 are available but flagged weak (fine for checksums, not for security); hash/hmac take text
(UTF-8) as input; hmac keys and random tokens pass through the MCP conversation, so do not use this for real
production secrets; compare_digest is constant-time inside this process only, not across the protocol;
UUIDv7/ULID rely on the system clock and are monotonic only within one call/process; hash_file reads only files
inside the allowed folder (MCP_ROOT) and refuses files over 4 GB."""
import base64, binascii, hashlib, hmac as _hmac, os, secrets, string, sys, time, uuid, zlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _sandbox

s = Server("id-and-hash-tools", "0.1.0")
STRONG = ["sha256", "sha384", "sha512", "sha224", "sha3_256", "sha3_384", "sha3_512", "sha3_224", "blake2b", "blake2s"]
WEAK = ["md5", "sha1"]  # broken for collision resistance; checksums only
ALGOS = STRONG + WEAK
MAX_TEXT = 4 * 1024 * 1024
MAX_FILE = 4 * 1024 ** 3
CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

ALG = {"type": "string", "enum": ALGOS, "description": "default sha256; md5 and sha1 are flagged weak"}
COUNT = {"type": "integer", "description": "how many to generate (1-100, default 1)"}


def _alg(name):
    if name not in ALGOS:
        raise ValueError(f"unknown algorithm {name!r}; choose from {', '.join(ALGOS)}")
    return name


def _text(t, label="text"):
    if not isinstance(t, str):
        raise ValueError(f"{label} must be a string")
    if len(t) > MAX_TEXT:
        raise ValueError(f"{label} too large (limit {MAX_TEXT} characters)")
    return t.encode("utf-8")


def _count(n):
    n = int(n)
    if not 1 <= n <= 100:
        raise ValueError("count must be between 1 and 100")
    return n


def _ms(ts):
    if ts is None:
        return time.time_ns() // 1_000_000
    ts = int(ts)
    if not 0 <= ts < 2 ** 48:
        raise ValueError("timestamp_ms must fit in 48 bits (0 .. 281474976710655)")
    return ts


def _weak(alg, out):
    if alg in WEAK:
        out["warning"] = f"{alg} is cryptographically broken: fine for checksums or legacy compatibility, never for security."
    return out


def uuid7_batch(count, timestamp_ms=None):
    """UUIDv7 per RFC 9562 section 5.7: 48-bit unix ms | ver 0111 | 12-bit rand_a | var 10 | 62-bit rand_b.
    Within one call, ids stay strictly increasing by incrementing the 74 random bits when the millisecond repeats (method 1 style)."""
    out, last_ts, last_rand = [], -1, 0
    fixed = timestamp_ms is not None
    base_ts = _ms(timestamp_ms)
    for _ in range(count):
        ts = base_ts if fixed else _ms(None)
        if ts <= last_ts:
            ts, rnd = last_ts, last_rand + 1
            if rnd >= 2 ** 74:  # counter exhausted: borrow from the next millisecond
                ts, rnd = last_ts + 1, secrets.randbits(74) >> 1
        else:
            rnd = secrets.randbits(74) >> 1  # leave top bit clear so the counter has headroom
        last_ts, last_rand = ts, rnd
        rand_a, rand_b = rnd >> 62, rnd & (2 ** 62 - 1)
        val = (ts << 80) | (0x7 << 76) | (rand_a << 64) | (0b10 << 62) | rand_b
        out.append(str(uuid.UUID(int=val)))
    return out


def ulid_batch(count, timestamp_ms=None):
    out, last_ts, last_rand = [], -1, 0
    fixed = timestamp_ms is not None
    base_ts = _ms(timestamp_ms)
    for _ in range(count):
        ts = base_ts if fixed else _ms(None)
        if ts <= last_ts:
            ts, rnd = last_ts, last_rand + 1
            if rnd >= 2 ** 80:
                ts, rnd = last_ts + 1, secrets.randbits(79)
        else:
            rnd = secrets.randbits(79)
        last_ts, last_rand = ts, rnd
        n = (ts << 80) | rnd
        out.append("".join(CROCKFORD[(n >> (5 * i)) & 31] for i in range(25, -1, -1)))
    return out


@s.tool("hash", "Hash text (UTF-8) with sha2/sha3/blake2 (md5 and sha1 allowed but flagged weak). Returns hex and base64.",
        {"text": {"type": "string"}, "algorithm": ALG}, ["text"])
def hash_text(text, algorithm="sha256"):
    alg = _alg(algorithm)
    d = hashlib.new(alg, _text(text)).digest()
    return _weak(alg, {"algorithm": alg, "hex": d.hex(), "base64": base64.b64encode(d).decode(), "bits": len(d) * 8})


@s.tool("hmac", "HMAC of text with a key (both UTF-8). Do not paste real production secrets: tool arguments are visible in the conversation.",
        {"key": {"type": "string"}, "text": {"type": "string"}, "algorithm": ALG}, ["key", "text"])
def hmac_tool(key, text, algorithm="sha256"):
    alg = _alg(algorithm)
    if not key:
        raise ValueError("key must not be empty")
    d = _hmac.new(_text(key, "key"), _text(text), alg).digest()
    return _weak(alg, {"algorithm": alg, "hex": d.hex(), "base64": base64.b64encode(d).decode()})


@s.tool("compare_digest", "Constant-time equality check of two strings (hmac.compare_digest), e.g. a computed vs expected digest. Set hex=true to ignore case, 0x prefix and spaces/colons in hex digests.",
        {"a": {"type": "string"}, "b": {"type": "string"}, "hex": {"type": "boolean"}}, ["a", "b"])
def compare_digest(a, b, hex=False):
    if hex:
        norm = lambda v: v.strip().lower().removeprefix("0x").replace(":", "").replace(" ", "")
        a, b = norm(a), norm(b)
    return {"equal": _hmac.compare_digest(_text(a, "a"), _text(b, "b")),
            "note": "Timing-safe within this process; the MCP transport itself is not a timing-safe channel."}


@s.tool("uuid4", "Random UUID version 4 (122 random bits from the OS CSPRNG).", {"count": COUNT})
def uuid4_tool(count=1):
    ids = [str(uuid.uuid4()) for _ in range(_count(count))]
    return ids if len(ids) > 1 else ids[0]


@s.tool("uuid7", "Time-ordered UUID version 7 per RFC 9562 (48-bit unix ms timestamp + random; sortable, strictly increasing within a call). Optional fixed timestamp_ms for reproducible prefixes.",
        {"count": COUNT, "timestamp_ms": {"type": "integer", "description": "unix epoch milliseconds (default: now)"}})
def uuid7_tool(count=1, timestamp_ms=None):
    ids = uuid7_batch(_count(count), timestamp_ms)
    return ids if len(ids) > 1 else ids[0]


@s.tool("ulid", "ULID: 26-character Crockford base32 (48-bit ms timestamp + 80 random bits), lexicographically sortable and strictly increasing within a call.",
        {"count": COUNT, "timestamp_ms": {"type": "integer", "description": "unix epoch milliseconds (default: now)"}})
def ulid_tool(count=1, timestamp_ms=None):
    ids = ulid_batch(_count(count), timestamp_ms)
    return ids if len(ids) > 1 else ids[0]


@s.tool("random_token", "Cryptographically secure random token via the secrets module. format: hex, urlsafe (base64url) or alnum (letters+digits, uses length). The value appears in the conversation, so do not use it as a production secret.",
        {"format": {"type": "string", "enum": ["hex", "urlsafe", "alnum"]}, "bytes": {"type": "integer", "description": "entropy bytes for hex/urlsafe (1-256, default 32)"},
         "length": {"type": "integer", "description": "characters for alnum (1-256, default 32)"}, "count": COUNT})
def random_token(format="urlsafe", bytes=32, length=32, count=1):
    n = _count(count)
    if format not in ("hex", "urlsafe", "alnum"):
        raise ValueError("format must be hex, urlsafe or alnum")
    out = []
    for _ in range(n):
        if format == "alnum":
            if not 1 <= int(length) <= 256:
                raise ValueError("length must be 1-256")
            out.append("".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(int(length))))
        else:
            if not 1 <= int(bytes) <= 256:
                raise ValueError("bytes must be 1-256")
            out.append(secrets.token_hex(int(bytes)) if format == "hex" else secrets.token_urlsafe(int(bytes)))
    return out if n > 1 else out[0]


@s.tool("crc32", "CRC-32 (zlib/IEEE) checksum of text (UTF-8). A checksum for accidental corruption only, not security.",
        {"text": {"type": "string"}}, ["text"])
def crc32_tool(text):
    c = zlib.crc32(_text(text)) & 0xFFFFFFFF
    return {"decimal": c, "hex": f"{c:08x}", "note": "Not a security hash."}


@s.tool("hash_file", "Hash a file inside the allowed folder, streamed in 1 MB chunks (any size up to 4 GB). algorithm: the hash list or crc32. Optional expected digest is compared in constant time.",
        {"path": {"type": "string"}, "algorithm": {"type": "string", "enum": ALGOS + ["crc32"]}, "expected": {"type": "string", "description": "hex digest to compare against"}}, ["path"])
def hash_file(path, algorithm="sha256", expected=None):
    if algorithm != "crc32":
        _alg(algorithm)
    full = _sandbox.safe_path(path)
    if not os.path.isfile(full):
        raise ValueError(f"not a file: {path}")
    size = os.path.getsize(full)
    if size > MAX_FILE:
        raise ValueError("file larger than 4 GB")
    h = hashlib.new(algorithm) if algorithm != "crc32" else None
    crc = 0
    with open(full, "rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            if h:
                h.update(chunk)
            else:
                crc = zlib.crc32(chunk, crc)
    hexd = h.hexdigest() if h else f"{crc & 0xFFFFFFFF:08x}"
    out = {"path": path, "algorithm": algorithm, "bytes": size, "hex": hexd}
    if expected is not None:
        e = expected.strip().lower().removeprefix("0x").replace(":", "").replace(" ", "")
        out["matches_expected"] = _hmac.compare_digest(e.encode(), hexd.encode())
    return _weak(algorithm, out)


if __name__ == "__main__":
    s.run()
