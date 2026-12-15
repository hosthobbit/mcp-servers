#!/usr/bin/env python3
"""MCP server: time HTTP(S) requests to ONE named host (DNS, TCP, TLS, first byte, total), repeat samples, single-port connect check, compare 2-5 URLs."""
import ipaddress, math, os, socket, ssl, statistics, sys, time, http.client, urllib.parse
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _http

# Limits: results describe the network path from THIS machine to the host at this moment (its DNS, ISP, routing, location);
# they are not a global uptime or availability measurement and one sample proves little. One GET per measurement, redirects are
# NOT followed (the 3xx status and Location are reported), body read capped at 1 MiB, 10 s timeout per socket operation.
# No ranges, no crawling, no banner grabbing. Private/loopback/link-local addresses are blocked exactly as in _http.check_url
# (MCP_ALLOW_PRIVATE=1 lifts it) and the addresses actually connected to are re-checked after our own DNS lookup.
s = Server("uptime-timing", "0.1.0")
TIMEOUT = 10
PORT_TIMEOUT = 5
MAX_BODY = 1024 * 1024
MAX_SAMPLES = 10
MIN_GAP = 1.0
NOTE = "Timings reflect the network path from this machine at this moment, not a global view of the site."
UA = _http.UA


def _ms(a, b):
    return round((b - a) * 1000, 1)


def _blocked_ip(addr):
    ip = ipaddress.ip_address(addr.split("%")[0])
    return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified


def _parse(url):
    if not isinstance(url, str) or not url.strip():
        raise ValueError("url must be a non-empty string")
    url = url.strip()
    p = urllib.parse.urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("only http(s) URLs are allowed")
    if p.username or p.password or "@" in p.netloc:
        raise ValueError("URLs with credentials are not allowed")
    try:
        port = p.port or (443 if p.scheme == "https" else 80)
    except ValueError:
        raise ValueError("invalid port in URL")
    return url, p, port


def _connect(host, port, timeout):
    """Resolve and connect. Returns (sock, ip, dns_ms, connect_ms)."""
    t0 = time.perf_counter()
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise OSError(f"DNS lookup failed for {host}: {e}")
    t1 = time.perf_counter()
    if os.environ.get("MCP_ALLOW_PRIVATE") != "1":
        for info in infos:
            if _blocked_ip(info[4][0]):
                raise ValueError(f"{host} resolves to a non-public address; set MCP_ALLOW_PRIVATE=1 to allow")
    last = None
    t2 = time.perf_counter()
    for fam, typ, proto, _, addr in infos:
        sock = socket.socket(fam, typ, proto)
        sock.settimeout(timeout)
        try:
            sock.connect(addr)
            return sock, addr[0], _ms(t0, t1), _ms(t2, time.perf_counter())
        except OSError as e:
            last = e
            sock.close()
    raise last or OSError("no addresses to connect to")


def measure(url, timeout=TIMEOUT):
    """One timed GET. Raises ValueError for blocked/bad URLs, OSError for network failures."""
    url, p, port = _parse(url)
    _http.check_url(url)  # same scheme + private-address rules as every other network server
    https = p.scheme == "https"
    sock, ip, dns_ms, tcp_ms = _connect(p.hostname, port, timeout)
    conn = None
    try:
        tls_ms = None
        if https:
            t = time.perf_counter()
            sock = ssl.create_default_context().wrap_socket(sock, server_hostname=p.hostname)
            tls_ms = _ms(t, time.perf_counter())
        conn = (http.client.HTTPSConnection if https else http.client.HTTPConnection)(p.hostname, port, timeout=timeout)
        conn.sock = sock  # reuse the socket we timed ourselves
        path = (p.path or "/") + ("?" + p.query if p.query else "")
        t_send = time.perf_counter()
        conn.request("GET", path, headers={"User-Agent": UA, "Accept-Encoding": "identity", "Connection": "close"})
        resp = conn.getresponse()
        t_head = time.perf_counter()
        n, truncated = 0, False
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            n += len(chunk)
            if n >= MAX_BODY:
                truncated = True
                break
        t_end = time.perf_counter()
        out = {"url": url, "resolved_ip": ip, "status": resp.status, "reason": resp.reason,
               "dns_ms": dns_ms, "tcp_connect_ms": tcp_ms, "tls_handshake_ms": tls_ms,
               "time_to_first_byte_ms": _ms(t_send, t_head), "total_ms": round(dns_ms + tcp_ms + (tls_ms or 0) + _ms(t_send, t_end), 1),
               "bytes_read": n, "body_truncated_at_1MiB": truncated,
               "note": NOTE + " time_to_first_byte_ms runs from sending the request to receiving the response headers; total_ms adds DNS, connect and TLS."}
        if 300 <= resp.status < 400:
            out["redirect_location_not_followed"] = (resp.getheader("Location") or "")[:300]
        return out
    finally:
        try:
            (conn.close() if conn else sock.close())
        except Exception:
            pass
        try:
            sock.close()
        except Exception:
            pass


def _err(url, e):
    return {"url": url, "error": f"{type(e).__name__}: {e}"}


def stats(values):
    v = sorted(values)
    if not v:
        return None
    return {"min": v[0], "median": round(statistics.median(v), 1), "p90": v[max(0, math.ceil(0.9 * len(v)) - 1)], "max": v[-1]}


def _int(v, name, lo, hi):
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        raise ValueError(f"{name} must be a whole number from {lo} to {hi}")
    return v


@s.tool("time_request", "Time ONE GET request to ONE URL: DNS, TCP connect, TLS handshake, time to first byte, total, status and bytes read "
        "(body capped at 1 MiB, redirects not followed). Private/loopback addresses are blocked. "
        "Results reflect the network path from this machine at this moment, not global uptime.",
        {"url": {"type": "string", "description": "http(s) URL of one host"}}, ["url"])
def time_request(url):
    return measure(url)


@s.tool("sample", "Time the same URL N times (1-10) at least 1 second apart and report min/median/p90/max for total and first-byte times, "
        "plus error count. Polite and sequential; one host only. Results reflect the network path from this machine, and a few samples are not an uptime figure.",
        {"url": {"type": "string"}, "count": {"type": "integer", "description": "1-10, default 5"},
         "interval_seconds": {"type": "number", "description": "gap between requests, 1-30, default 1"}}, ["url"])
def sample(url, count=5, interval_seconds=1):
    count = _int(count, "count", 1, MAX_SAMPLES)
    if isinstance(interval_seconds, bool) or not isinstance(interval_seconds, (int, float)) or not MIN_GAP <= interval_seconds <= 30:
        raise ValueError("interval_seconds must be a number from 1 to 30")
    _parse(url)
    _http.check_url(url)  # fail fast on bad or blocked URLs before any sleeping
    runs, errors = [], []
    for i in range(count):
        if i:
            time.sleep(interval_seconds)
        try:
            runs.append(measure(url))
        except ValueError:
            raise
        except Exception as e:
            errors.append(f"request {i + 1}: {type(e).__name__}: {e}")
    return {"url": url.strip(), "requested": count, "succeeded": len(runs), "failed": len(errors), "errors": errors,
            "total_ms": stats([r["total_ms"] for r in runs]), "time_to_first_byte_ms": stats([r["time_to_first_byte_ms"] for r in runs]),
            "statuses": sorted({r["status"] for r in runs}), "p90_method": "nearest rank", "note": NOTE}


@s.tool("port_check", "Check whether ONE TCP port (1-65535) on ONE host accepts a connection. Connect only: no data is sent, no banner is read, "
        "5 second timeout. Private/loopback addresses are blocked. Result reflects the network path from this machine (a firewall here or there can look like 'closed').",
        {"host": {"type": "string", "description": "hostname or IP, no scheme or port"}, "port": {"type": "integer", "description": "1-65535"}}, ["host", "port"])
def port_check(host, port):
    port = _int(port, "port", 1, 65535)
    if not isinstance(host, str) or not host.strip() or any(c in host for c in "/@ ?#[]") or host.strip().count(":") == 1:
        raise ValueError("host must be a bare hostname or IP address (no scheme, port, path or credentials)")
    host = host.strip()
    _http.check_url(f"http://[{host}]" if ":" in host else f"http://{host}")
    try:
        sock, ip, dns_ms, tcp_ms = _connect(host, port, PORT_TIMEOUT)
    except ValueError:
        raise
    except socket.timeout:
        return {"host": host, "port": port, "state": "timeout", "detail": "no answer within 5 s (dropped by a firewall or host down)", "note": NOTE}
    except ConnectionRefusedError:
        return {"host": host, "port": port, "state": "closed", "detail": "connection refused", "note": NOTE}
    except OSError as e:
        return {"host": host, "port": port, "state": "error", "detail": f"{type(e).__name__}: {e}", "note": NOTE}
    sock.close()
    return {"host": host, "port": port, "state": "open", "resolved_ip": ip, "dns_ms": dns_ms, "tcp_connect_ms": tcp_ms, "note": NOTE}


@s.tool("compare_urls", "Time 2 to 5 URLs one after another (one request each, at least 1 second apart) and rank them by total time. "
        "A failing URL is reported with its error instead of stopping the run. Results reflect the network path from this machine.",
        {"urls": {"type": "array", "items": {"type": "string"}, "description": "2-5 http(s) URLs"}}, ["urls"])
def compare_urls(urls):
    if not isinstance(urls, list) or not 2 <= len(urls) <= 5:
        raise ValueError("urls must be a list of 2 to 5 URLs")
    for u in urls:
        _parse(u)
    results = []
    for i, u in enumerate(urls):
        if i:
            time.sleep(MIN_GAP)
        try:
            r = measure(u)
            results.append({k: r[k] for k in ("url", "status", "dns_ms", "tcp_connect_ms", "tls_handshake_ms", "time_to_first_byte_ms", "total_ms", "bytes_read")})
        except (ValueError, OSError) as e:
            results.append(_err(u, e))
    ok = sorted((r for r in results if "total_ms" in r), key=lambda r: r["total_ms"])
    return {"results": results, "fastest_to_slowest": [r["url"] for r in ok], "note": NOTE + " One request each, so treat differences as indicative only."}


if __name__ == "__main__":
    s.run()
