"""Shared helper: a small raw DNS client (RFC 1035 wire format) over UDP with TCP fallback.

Builds queries, parses responses (including name compression), and can build responses for offline tests.
Limits: no DNSSEC validation (the AD bit is only reported as the resolver claimed it), no DoH/DoT,
record types beyond A AAAA NS CNAME PTR MX TXT SOA CAA are returned as hex.
"""
import ipaddress, os, random, socket, struct, time

TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "OPT": 41, "CAA": 257}
TYPE_NAMES = {v: k for k, v in TYPES.items()}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
PUBLIC_RESOLVERS = ("1.1.1.1", "8.8.8.8", "9.9.9.9")
MAX_RECORDS = 200


class DNSError(ValueError):
    pass


def normalise_name(name):
    """Lower-case, strip trailing dot, convert IDN to punycode, validate label lengths. Returns text without trailing dot."""
    if not isinstance(name, str) or not name.strip():
        raise DNSError("a domain name is required")
    n = name.strip().rstrip(".")
    if not n:
        return ""  # root
    if any(c.isspace() or c in "/\\@:" for c in n):
        raise DNSError(f"not a valid domain name: {name!r}")
    try:
        n = n.encode("idna").decode("ascii")
    except UnicodeError:
        raise DNSError(f"not a valid domain name: {name!r}")
    labels = n.split(".")
    if len(n) > 253 or any(not l or len(l) > 63 for l in labels):
        raise DNSError(f"not a valid domain name (empty or over-long label): {name!r}")
    return n.lower()


def pack_name(name):
    n = normalise_name(name)
    if not n:
        return b"\x00"
    return b"".join(bytes([len(l)]) + l.encode("ascii") for l in n.split(".")) + b"\x00"


def read_name(buf, off):
    """Return (name, offset_after_name). Follows compression pointers with a loop guard."""
    labels, jumps, end = [], 0, None
    while True:
        if off >= len(buf):
            raise DNSError("truncated name")
        ln = buf[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:
            if off + 1 >= len(buf):
                raise DNSError("truncated pointer")
            ptr = ((ln & 0x3F) << 8) | buf[off + 1]
            if end is None:
                end = off + 2
            jumps += 1
            if jumps > 20 or ptr >= len(buf):
                raise DNSError("bad compression pointer")
            off = ptr
            continue
        if ln & 0xC0:
            raise DNSError("unsupported label type")
        if off + 1 + ln > len(buf):
            raise DNSError("truncated label")
        labels.append(buf[off + 1: off + 1 + ln].decode("latin-1"))
        off += 1 + ln
        if sum(len(l) + 1 for l in labels) > 255:
            raise DNSError("name too long")
    return ".".join(labels), (end if end is not None else off)


def build_query(name, qtype="A", qid=None, edns=True):
    t = TYPES.get(qtype.upper()) if isinstance(qtype, str) else qtype
    if t is None:
        raise DNSError(f"unsupported record type {qtype!r}")
    qid = random.randrange(0, 65536) if qid is None else qid
    hdr = struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 1 if edns else 0)
    q = pack_name(name) + struct.pack(">HH", t, 1)
    opt = b"\x00" + struct.pack(">HHIH", 41, 4096, 0, 0) if edns else b""
    return hdr + q + opt


def _txt_strings(rd):
    out, i = [], 0
    while i < len(rd):
        ln = rd[i]
        if i + 1 + ln > len(rd):
            raise DNSError("bad TXT rdata")
        out.append(rd[i + 1: i + 1 + ln])
        i += 1 + ln
    return out


def parse_rdata(rtype, buf, off, rdlen):
    """Return (data_string, fields_dict) for one record's rdata."""
    rd = buf[off: off + rdlen]
    if len(rd) != rdlen:
        raise DNSError("truncated rdata")
    try:
        if rtype == 1 and rdlen == 4:
            a = str(ipaddress.IPv4Address(rd)); return a, {"address": a}
        if rtype == 28 and rdlen == 16:
            a = str(ipaddress.IPv6Address(rd)); return a, {"address": a}
        if rtype in (2, 5, 12):
            n, _ = read_name(buf, off); return n, {"target": n}
        if rtype == 15:
            pref = struct.unpack(">H", rd[:2])[0]
            n, _ = read_name(buf, off + 2)
            return f"{pref} {n}", {"preference": pref, "exchange": n}
        if rtype == 16:
            parts = [p.decode("utf-8", "replace") for p in _txt_strings(rd)]
            return "".join(parts), {"strings": parts}
        if rtype == 6:
            m, o = read_name(buf, off); r, o = read_name(buf, o)
            serial, refresh, retry, expire, minimum = struct.unpack(">IIIII", buf[o: o + 20])
            return (f"{m} {r} {serial} {refresh} {retry} {expire} {minimum}",
                    {"mname": m, "rname": r, "serial": serial, "refresh": refresh, "retry": retry, "expire": expire, "minimum": minimum})
        if rtype == 257:
            flags, tl = rd[0], rd[1]
            tag, val = rd[2: 2 + tl].decode("ascii", "replace"), rd[2 + tl:].decode("utf-8", "replace")
            return f'{flags} {tag} "{val}"', {"flags": flags, "tag": tag, "value": val}
    except (struct.error, IndexError, ValueError) as e:
        if isinstance(e, DNSError):
            raise
        raise DNSError(f"bad rdata for type {rtype}")
    return rd.hex(), {"hex": rd.hex()}


def parse_response(buf):
    """Parse a DNS message into a dict. Raises DNSError on malformed input."""
    if len(buf) < 12:
        raise DNSError("response too short")
    qid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", buf[:12])
    off, questions = 12, []
    for _ in range(qd):
        n, off = read_name(buf, off)
        if off + 4 > len(buf):
            raise DNSError("truncated question")
        t, c = struct.unpack(">HH", buf[off: off + 4]); off += 4
        questions.append({"name": n.lower(), "type": TYPE_NAMES.get(t, str(t))})
    sections = {}
    for label, count in (("answers", an), ("authority", ns), ("additional", ar)):
        recs = []
        for _ in range(min(count, 1000)):
            n, off = read_name(buf, off)
            if off + 10 > len(buf):
                raise DNSError("truncated record")
            t, c, ttl, rdlen = struct.unpack(">HHIH", buf[off: off + 10]); off += 10
            data, fields = parse_rdata(t, buf, off, rdlen)
            off += rdlen
            if t != 41:
                recs.append({"name": n.lower(), "type": TYPE_NAMES.get(t, str(t)), "ttl": ttl, "data": data, "fields": fields})
        sections[label] = recs
    rcode = flags & 0xF
    return {"id": qid, "rcode": RCODES.get(rcode, str(rcode)), "truncated": bool(flags & 0x200), "authoritative": bool(flags & 0x400),
            "recursion_available": bool(flags & 0x80), "authenticated_data": bool(flags & 0x20), "questions": questions, **sections}


# --- response building (used by offline tests) -------------------------------------------------------------------------
def encode_rdata(rtype, value):
    t = TYPES[rtype]
    if t == 1: return ipaddress.IPv4Address(value).packed
    if t == 28: return ipaddress.IPv6Address(value).packed
    if t in (2, 5, 12): return pack_name(value)
    if t == 15: return struct.pack(">H", value[0]) + pack_name(value[1])
    if t == 16:
        parts = [value] if isinstance(value, str) else value
        out = b""
        for p in parts:
            b = p.encode("utf-8")
            while len(b) > 255:
                out += bytes([255]) + b[:255]; b = b[255:]
            out += bytes([len(b)]) + b
        return out
    if t == 6:
        return pack_name(value[0]) + pack_name(value[1]) + struct.pack(">IIIII", *value[2:7])
    if t == 257:
        tag = value[1].encode(); return bytes([value[0], len(tag)]) + tag + value[2].encode()
    raise DNSError(f"cannot encode {rtype}")


def build_response(qname, qtype, records=(), qid=1, rcode=0, truncated=False):
    """records: iterable of (type_name, ttl, value). Answer names point at the question name (compression)."""
    flags = 0x8180 | rcode | (0x200 if truncated else 0)
    msg = struct.pack(">HHHHHH", qid, flags, 1, len(records), 0, 0) + pack_name(qname) + struct.pack(">HH", TYPES[qtype], 1)
    for rt, ttl, val in records:
        rd = encode_rdata(rt, val)
        msg += b"\xc0\x0c" + struct.pack(">HHIH", TYPES[rt], 1, ttl, len(rd)) + rd
    return msg


# --- network ------------------------------------------------------------------------------------------------------------
def system_resolvers():
    """Nameservers from /etc/resolv.conf (the user's own configured resolvers; may be private addresses)."""
    out = []
    try:
        with open("/etc/resolv.conf", encoding="utf-8", errors="replace") as f:
            for line in f:
                p = line.split()
                if len(p) >= 2 and p[0] == "nameserver":
                    try:
                        ipaddress.ip_address(p[1].split("%")[0]); out.append(p[1].split("%")[0])
                    except ValueError:
                        pass
    except OSError:
        pass
    return out[:3]


def _tcp_query(wire, server, port, timeout):
    fam = socket.AF_INET6 if ":" in server else socket.AF_INET
    with socket.socket(fam, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect((server, port))
        s.sendall(struct.pack(">H", len(wire)) + wire)
        def rd(n):
            b = b""
            while len(b) < n:
                c = s.recv(n - len(b))
                if not c:
                    raise DNSError("connection closed early")
                b += c
            return b
        ln = struct.unpack(">H", rd(2))[0]
        return rd(ln)


def query(name, qtype, server, timeout=3.0, port=53):
    """Send one query to `server` (IP string). UDP first, TCP if truncated. Returns parse_response() dict plus 'transport' and 'ms'."""
    wire = build_query(name, qtype)
    qid = struct.unpack(">H", wire[:2])[0]
    fam = socket.AF_INET6 if ":" in server else socket.AF_INET
    t0, data, transport = time.time(), None, "udp"
    last_err = None
    for _ in range(2):  # one retry on timeout
        try:
            with socket.socket(fam, socket.SOCK_DGRAM) as s:
                s.settimeout(timeout)
                s.sendto(wire, (server, port))
                deadline = time.time() + timeout
                while True:
                    s.settimeout(max(0.05, deadline - time.time()))
                    d, addr = s.recvfrom(65535)
                    if addr[0] == server and len(d) >= 12 and struct.unpack(">H", d[:2])[0] == qid:
                        data = d
                        break
            break
        except socket.timeout:
            last_err = DNSError(f"timeout waiting for {server}")
        except OSError as e:
            raise DNSError(f"cannot reach {server}: {e}")
    if data is None:
        raise last_err or DNSError("no response")
    res = parse_response(data)
    if res["truncated"]:
        try:
            res = parse_response(_tcp_query(wire, server, port, timeout)); transport = "tcp"
        except (OSError, struct.error) as e:
            raise DNSError(f"response truncated and TCP retry failed: {e}")
    res["transport"], res["ms"] = transport, int((time.time() - t0) * 1000)
    return res


def resolve(name, qtype, resolver="1.1.1.1", timeout=3.0):
    """query() through a named public resolver or 'system'. Returns the parsed dict."""
    if resolver == "system":
        servers = system_resolvers()
        if not servers:
            raise DNSError("no system resolver found in /etc/resolv.conf")
        err = None
        for sv in servers:
            try:
                return {**query(name, qtype, sv, timeout), "resolver": sv}
            except DNSError as e:
                err = e
        raise err
    if resolver not in PUBLIC_RESOLVERS:
        raise DNSError(f"resolver must be one of {', '.join(PUBLIC_RESOLVERS)} or 'system'")
    return {**query(name, qtype, resolver, timeout), "resolver": resolver}


def txt_records(name, resolver="1.1.1.1", timeout=3.0):
    """Return (list_of_txt_strings, rcode). Empty list when there is no data."""
    r = resolve(name, "TXT", resolver, timeout)
    return [a["data"] for a in r["answers"] if a["type"] == "TXT"], r["rcode"]


def reverse_name(ip):
    a = ipaddress.ip_address(ip)
    return a.reverse_pointer


def is_public_ip(ip):
    a = ipaddress.ip_address(ip)
    return not (a.is_private or a.is_loopback or a.is_link_local or a.is_reserved or a.is_multicast or a.is_unspecified)


def allow_private():
    return os.environ.get("MCP_ALLOW_PRIVATE") == "1"
