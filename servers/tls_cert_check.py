#!/usr/bin/env python3
"""MCP server: check a site's TLS certificate (expiry, issuer, SANs, protocol, cipher, chain verification, hostname match).

Limits: one handshake from this machine's point of view using this machine's CA store and SNI = the host name given. It does not
list the full chain, check revocation (OCSP/CRL) or test weak protocol versions. Details of an untrusted certificate are read with
Python's internal certificate decoder (ssl._ssl._test_decode_cert); if that is missing, only trust and expiry-free info is given.
Private/loopback targets are refused unless MCP_ALLOW_PRIVATE=1. For servers you own; short timeouts, one connection or two per host.
"""
import os, re, socket, ssl, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _http

s = Server("tls-cert-check", "0.1.0")
WARN_DAYS = 30
TIMEOUT = 6.0
MAX_HOSTS = 10


def parse_host(host):
    if not isinstance(host, str) or not host.strip():
        raise ValueError("host is required")
    h = host.strip().lower()
    h = re.sub(r"^[a-z]+://", "", h).split("/")[0]
    if "@" in h or re.search(r"\s", h) or not h:
        raise ValueError(f"not a valid host: {host!r}")
    return h


def _flatten(rdns):
    return {k: v for rdn in rdns for k, v in rdn}


def hostname_matches(host, sans):
    """sans: list of ('DNS', name) / ('IP Address', ip). RFC 6125-style: wildcard only as the whole leftmost label."""
    host = host.lower().rstrip(".")
    for kind, val in sans:
        val = val.lower().rstrip(".")
        if kind == "IP Address":
            if host == val:
                return True
        elif kind == "DNS":
            if val == host:
                return True
            if val.startswith("*.") and "*" not in val[2:]:
                hl, _, rest = host.partition(".")
                if rest == val[2:] and hl and not host.replace(".", "").isdigit():
                    return True
    return False


def summarise_cert(cert, host, now=None):
    """cert: dict in ssl.getpeercert() format. Pure; returns expiry/identity facts and warnings."""
    now = time.time() if now is None else now
    nb, na = ssl.cert_time_to_seconds(cert["notBefore"]), ssl.cert_time_to_seconds(cert["notAfter"])
    days = int((na - now) // 86400)
    sans = list(cert.get("subjectAltName", ()))
    subj, iss = _flatten(cert.get("subject", ())), _flatten(cert.get("issuer", ()))
    warnings = []
    if now > na:
        warnings.append(f"EXPIRED {-days} day(s) ago")
    elif days < WARN_DAYS:
        warnings.append(f"expires in {days} day(s) (under {WARN_DAYS})")
    if now < nb:
        warnings.append("certificate is not valid yet")
    match = hostname_matches(host, sans) if sans else False
    if not match:
        warnings.append("hostname does not match any subject alternative name" + ("" if sans else " (certificate has no SANs)"))
    return {"subject_cn": subj.get("commonName"), "issuer": iss.get("organizationName") or iss.get("commonName"),
            "issuer_cn": iss.get("commonName"), "not_before": cert["notBefore"], "not_after": cert["notAfter"],
            "days_to_expiry": days, "expired": now > na, "sans": [v for _, v in sans][:50], "san_count": len(sans),
            "hostname_match": match, "self_signed": bool(subj) and subj == iss, "serial": cert.get("serialNumber"), "warnings": warnings}


def decode_der(der):
    pem = ssl.DER_cert_to_PEM_cert(der)
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "c.pem")
        with open(p, "w") as f:
            f.write(pem)
        return ssl._ssl._test_decode_cert(p)


def _handshake(host, port, verify):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    if not verify:
        ctx.verify_mode = ssl.CERT_NONE
    ip_host = re.fullmatch(r"[\d.]+|[0-9a-f:]+", host) is not None
    with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
        with ctx.wrap_socket(sock, server_hostname=None if ip_host else host) as t:
            cert = t.getpeercert() if verify else {}
            der = t.getpeercert(binary_form=True)
            return cert, der, t.version(), t.cipher()


def check(host, port=443):
    host = parse_host(host)
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise ValueError("port must be an integer 1-65535")
    _http.check_url(f"https://{host}:{port}/")  # private/loopback refusal, same rule as _http
    verify_msg, cert = None, None
    try:
        cert, der, ver, cipher = _handshake(host, port, True)
        trusted = True
    except ssl.SSLCertVerificationError as e:
        trusted, verify_msg = False, e.verify_message or str(e)
    except (OSError, ssl.SSLError) as e:
        raise ValueError(f"TLS handshake with {host}:{port} failed: {type(e).__name__}: {e}")
    if not trusted:
        try:
            _, der, ver, cipher = _handshake(host, port, False)
            cert = decode_der(der)
        except (OSError, ssl.SSLError) as e:
            raise ValueError(f"TLS handshake with {host}:{port} failed: {e}")
        except (AttributeError, ValueError):
            cert = None
    out = {"host": host, "port": port, "protocol": ver, "cipher": cipher[0] if cipher else None,
           "cipher_bits": cipher[2] if cipher else None, "chain_verified": trusted,
           "verification_error": verify_msg}
    if cert:
        info = summarise_cert(cert, host)
        out.update(info)
    else:
        out["warnings"] = ["could not decode certificate details"]
    if not trusted:
        out.setdefault("warnings", []).insert(0, f"chain NOT verified: {verify_msg}")
    if ver in ("TLSv1", "TLSv1.1"):
        out.setdefault("warnings", []).append(f"outdated protocol {ver}")
    out["status"] = "problem" if out["warnings"] and any(("EXPIRED" in w or "NOT verified" in w or "does not match" in w or "not valid yet" in w) for w in out["warnings"]) else ("warning" if out["warnings"] else "ok")
    return out


@s.tool("check", "TLS handshake with host:port and report days to expiry, issuer, subject, SANs, protocol, cipher, chain verification and hostname match. Warns under 30 days. Own sites only.",
        {"host": {"type": "string", "description": "host name, e.g. example.com"}, "port": {"type": "integer", "description": "default 443"}}, ["host"])
def check_tool(host, port=443):
    return check(host, port)


@s.tool("check_many", "Run check on up to 10 hosts (host or host:port) and return a summary sorted by soonest expiry, with warnings.",
        {"hosts": {"type": "array", "items": {"type": "string"}, "maxItems": MAX_HOSTS}}, ["hosts"])
def check_many(hosts):
    if not isinstance(hosts, list) or not hosts:
        raise ValueError("hosts must be a non-empty list")
    if len(hosts) > MAX_HOSTS:
        raise ValueError(f"at most {MAX_HOSTS} hosts per call")
    results = []
    for h in hosts:
        try:
            hh, pp = parse_host(h), 443
            m = re.fullmatch(r"(.+):(\d{1,5})", hh)
            if m and ":" not in m.group(1):
                hh, pp = m.group(1), int(m.group(2))
            r = check(hh, pp)
            results.append({"host": f"{hh}:{pp}", "status": r["status"], "days_to_expiry": r.get("days_to_expiry"),
                            "issuer": r.get("issuer"), "chain_verified": r["chain_verified"], "warnings": r["warnings"]})
        except (ValueError, TypeError) as e:
            results.append({"host": str(h)[:100], "status": "error", "error": str(e)})
    results.sort(key=lambda r: (r.get("days_to_expiry") is None, r.get("days_to_expiry") or 0))
    return {"checked": len(results), "problems": sum(r["status"] != "ok" for r in results), "results": results}


if __name__ == "__main__":
    s.run()
