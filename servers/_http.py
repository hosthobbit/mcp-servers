"""Shared helper: polite, bounded, SSRF-aware HTTP GET for servers that call public no-key APIs or pages."""
import ipaddress, json, os, socket, time, urllib.parse, urllib.request

UA = "mcp-servers/0.1 (open-source helper)"
MAX_BYTES = 2 * 1024 * 1024
_last = [0.0]


class _NoRedirectToPrivate(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        check_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def check_url(url):
    p = urllib.parse.urlparse(url)
    if p.scheme not in ("http", "https") or not p.hostname:
        raise ValueError("only http(s) URLs are allowed")
    if os.environ.get("MCP_ALLOW_PRIVATE") == "1":
        return
    try:
        infos = socket.getaddrinfo(p.hostname, p.port or (443 if p.scheme == "https" else 80), proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise ValueError(f"cannot resolve {p.hostname}: {e}")
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise ValueError(f"{p.hostname} resolves to a non-public address; set MCP_ALLOW_PRIVATE=1 to allow")


def get(url, timeout=15, max_bytes=MAX_BYTES, headers=None, method="GET", min_gap=1.0):
    """Return (status, headers_dict, body_bytes). Raises ValueError for blocked URLs."""
    check_url(url)
    wait = min_gap - (time.time() - _last[0])
    if wait > 0:
        time.sleep(wait)
    _last[0] = time.time()
    req = urllib.request.Request(url, headers={"User-Agent": UA, **(headers or {})}, method=method)
    opener = urllib.request.build_opener(_NoRedirectToPrivate)
    try:
        with opener.open(req, timeout=timeout) as r:
            body = r.read(max_bytes + 1)[:max_bytes] if method != "HEAD" else b""
            return r.status, {k.lower(): v for k, v in r.headers.items()}, body
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in (e.headers or {}).items()}, (e.read(max_bytes) if method != "HEAD" else b"")


def get_json(url, **kw):
    status, _, body = get(url, **kw)
    if status != 200:
        raise ValueError(f"HTTP {status} from {urllib.parse.urlparse(url).hostname}")
    return json.loads(body.decode("utf-8"))
