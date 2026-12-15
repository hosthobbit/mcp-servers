import os, ssl, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "servers"))
sys.path.insert(0, os.path.dirname(__file__))
import tls_cert_check as t
from helpers import rpc, call, is_error

CERT = {"subject": ((("commonName", "example.com"),),), "issuer": ((("countryName", "US"),), (("organizationName", "Example CA"),), (("commonName", "Example CA R3"),)),
        "notBefore": "Jan  1 00:00:00 2026 GMT", "notAfter": "Mar 31 00:00:00 2026 GMT", "serialNumber": "ABC123",
        "subjectAltName": (("DNS", "example.com"), ("DNS", "*.example.com"), ("IP Address", "192.0.2.5"))}
NOW = ssl.cert_time_to_seconds("Mar 10 00:00:00 2026 GMT")


class Pure(unittest.TestCase):
    def test_days_and_warning(self):
        r = t.summarise_cert(CERT, "example.com", now=NOW)
        self.assertEqual(r["days_to_expiry"], 21)
        self.assertTrue(any("expires in 21" in w for w in r["warnings"]))
        self.assertEqual(r["issuer"], "Example CA")

    def test_healthy(self):
        r = t.summarise_cert(CERT, "www.example.com", now=ssl.cert_time_to_seconds("Jan 15 00:00:00 2026 GMT"))
        self.assertEqual(r["warnings"], []); self.assertTrue(r["hostname_match"])

    def test_expired(self):
        r = t.summarise_cert(CERT, "example.com", now=ssl.cert_time_to_seconds("Apr 5 00:00:00 2026 GMT"))
        self.assertTrue(r["expired"]); self.assertTrue(any("EXPIRED 5" in w for w in r["warnings"]))

    def test_not_yet_valid(self):
        r = t.summarise_cert(CERT, "example.com", now=ssl.cert_time_to_seconds("Dec 1 00:00:00 2025 GMT"))
        self.assertTrue(any("not valid yet" in w for w in r["warnings"]))

    def test_hostname_matching(self):
        sans = CERT["subjectAltName"]
        self.assertTrue(t.hostname_matches("a.example.com", sans))
        self.assertFalse(t.hostname_matches("a.b.example.com", sans))   # wildcard is one label only
        self.assertFalse(t.hostname_matches("evil.com", sans))
        self.assertTrue(t.hostname_matches("192.0.2.5", sans))
        self.assertFalse(t.hostname_matches(".example.com", sans))

    def test_mismatch_and_no_san(self):
        r = t.summarise_cert(CERT, "other.org", now=ssl.cert_time_to_seconds("Jan 15 00:00:00 2026 GMT"))
        self.assertFalse(r["hostname_match"])
        c2 = {k: v for k, v in CERT.items() if k != "subjectAltName"}
        self.assertIn("no SANs", t.summarise_cert(c2, "example.com", now=NOW)["warnings"][-1])

    def test_bad_inputs(self):
        for h in ("", "  ", "user@example.com", "bad host"):
            with self.assertRaises(ValueError):
                t.parse_host(h)
        self.assertEqual(t.parse_host("HTTPS://Example.com/path"), "example.com")
        for p in (0, 70000, "443", True):
            with self.assertRaises(ValueError):
                t.check("example.com", p)

    def test_private_refused_and_limit(self):
        with self.assertRaises(ValueError):
            t.check("127.0.0.1")
        with self.assertRaises(ValueError):
            t.check_many(["example.com"] * 11)
        with self.assertRaises(ValueError):
            t.check_many([])
        r = t.check_many(["localhost"])
        self.assertEqual(r["results"][0]["status"], "error")


class Protocol(unittest.TestCase):
    def test_end_to_end(self):
        out = rpc("tls_cert_check.py", [{"method": "tools/list"}, call("check", {"host": "127.0.0.1"}), call("check_many", {"hosts": []}), call("check", {})])
        self.assertEqual({x["name"] for x in out[2]["result"]["tools"]}, {"check", "check_many"})
        self.assertTrue(is_error(out[3])); self.assertTrue(is_error(out[4])); self.assertTrue(is_error(out[5]))


if __name__ == "__main__":
    unittest.main()
