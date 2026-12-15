import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "servers"))
sys.path.insert(0, os.path.dirname(__file__))
import email_auth_check as e
from helpers import rpc, call, data, is_error

K2048 = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAqD9koQWg4IullAVKQ0BvYy//RMf6Q7FCclyDgpTWGINyejuX79WI8Kdl7N0dO4fvyFnYCdDWBkurYfTADPxcaFUm6TCJxqLfgL3LvxJo6Xm5378wbDH7x3XSQ+IhZdIfrN6dc/CsyMsp+HDa5m2dZBnhOlmAyxmfllm2sxx1tjgibHFWBSAzddlIxAMVIauXAdWgmVtnFf/kjiA7BWhx3QfnvO4MHtDLQboqmxRtnqU3tkAvqDGkbYo8x3kA1ZI4/oSqWQFVaQN2/7UdAQtHWZaXqX9X0v/71Fg6G0kFLETSi112zZzQFx7If/78SJaP5EFfVONJFwlbMaKTqBz6fwIDAQAB"
K1024 = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDCXyS9JrHxW5wE7hpDfayuwrrJkq/tRwVF3X/2Ylu4sV7CVXN6ld5mTZqsnUUPyeV9h2LYfqbDhTdhbAe5c0yAbFRHxpuNynCa4f3eyiLk5SmPFmI7fOO2MUxacjluKxFZ8bPIaJrGcqF2UWO5co/m8EcnGbq+P9T9HRDMNPphWQIDAQAB"


def msgs(r, level):
    return [i["message"] for i in r["issues"] if i["level"] == level]


class SPF(unittest.TestCase):
    def test_good(self):
        r = e.parse_spf("v=spf1 ip4:192.0.2.0/24 include:_spf.example.net -all")
        self.assertTrue(r["valid"]); self.assertEqual(r["all"], "-"); self.assertEqual(r["static_lookups"], 1); self.assertEqual(msgs(r, "error"), [])

    def test_all_qualifiers(self):
        self.assertTrue(msgs(e.parse_spf("v=spf1 +all"), "error"))
        self.assertTrue(msgs(e.parse_spf("v=spf1 all"), "error"))     # bare all == +all
        self.assertTrue(any("?all" in m for m in msgs(e.parse_spf("v=spf1 ?all"), "warn")))
        self.assertTrue(any("~all" in i["message"] for i in e.parse_spf("v=spf1 ~all")["issues"]))
        self.assertTrue(msgs(e.parse_spf("v=spf1 mx"), "warn"))

    def test_bad_records(self):
        self.assertFalse(e.parse_spf("hello world")["valid"])
        r = e.parse_spf("v=spf1 ip4:999.1.1.1 bogus:x -all")
        self.assertEqual(len(msgs(r, "error")), 2)
        self.assertTrue(any("after 'all'" in m for m in msgs(e.parse_spf("v=spf1 -all a"), "warn")))
        with self.assertRaises(ValueError):
            e.parse_spf("  ")

    def test_static_limit(self):
        r = e.parse_spf("v=spf1 " + " ".join(f"include:d{i}.example.com" for i in range(11)) + " -all")
        self.assertEqual(r["static_lookups"], 11); self.assertTrue(msgs(r, "error"))

    def test_tree_counts_nested_lookups(self):
        zone = {"example.com": ["v=spf1 include:a.example.net include:b.example.net mx -all"],
                "a.example.net": ["v=spf1 a mx include:c.example.net ~all"], "b.example.net": ["v=spf1 ip4:192.0.2.1 -all"],
                "c.example.net": ["v=spf1 a:x.example.org ptr -all"]}
        t = e.spf_tree("example.com", lambda d: zone.get(d, []))
        self.assertEqual(t["lookups"], 2 + 1 + 2 + 1 + 2)  # includes(2)+mx, a+mx+include c, a+ptr
        self.assertFalse(msgs({"issues": t["issues"]}, "error"))

    def test_tree_over_limit_loop_missing_multiple(self):
        zone = {"example.com": ["v=spf1 " + " ".join(f"a:h{i}.example.com" for i in range(11)) + " -all"]}
        self.assertTrue(any("limit is 10" in m for m in msgs({"issues": e.spf_tree("example.com", lambda d: zone.get(d, []))["issues"]}, "error")))
        loop = {"a.com": ["v=spf1 include:b.com -all"], "b.com": ["v=spf1 include:a.com -all"]}
        self.assertTrue(any("loop" in m for m in msgs({"issues": e.spf_tree("a.com", lambda d: loop[d])["issues"]}, "error")))
        miss = e.spf_tree("a.com", lambda d: ["v=spf1 include:gone.example -all"] if d == "a.com" else [])
        self.assertTrue(any("no SPF" in m for m in msgs({"issues": miss["issues"]}, "error")))
        multi = e.spf_tree("a.com", lambda d: ["v=spf1 -all", "v=spf1 +all"])
        self.assertTrue(any("2 SPF records" in m for m in msgs({"issues": multi["issues"]}, "error")))

    def test_redirect_counts_only_without_all(self):
        self.assertEqual(e.parse_spf("v=spf1 redirect=_spf.example.com")["static_lookups"], 1)
        self.assertEqual(e.parse_spf("v=spf1 -all redirect=_spf.example.com")["static_lookups"], 0)


class DMARC(unittest.TestCase):
    def test_good(self):
        r = e.parse_dmarc("v=DMARC1; p=reject; rua=mailto:d@example.com; adkim=s")
        self.assertTrue(r["valid"]); self.assertEqual((r["policy"], r["pct"]), ("reject", 100)); self.assertEqual(r["rua"], ["mailto:d@example.com"])

    def test_weak_and_bad(self):
        r = e.parse_dmarc("v=DMARC1; p=none; pct=50")
        self.assertTrue(r["valid"]); self.assertTrue(any("monitors" in m for m in msgs(r, "warn"))); self.assertTrue(any("rua" in m for m in msgs(r, "warn")))
        self.assertTrue(any("pct=50" in m for m in msgs(e.parse_dmarc("v=DMARC1; p=quarantine; pct=50; rua=mailto:a@b.co"), "warn")))
        self.assertFalse(e.parse_dmarc("v=DMARC1; p=banana")["valid"])
        self.assertFalse(e.parse_dmarc("v=DMARC1; p=reject; pct=900")["valid"])
        self.assertFalse(e.parse_dmarc("p=reject")["valid"])
        self.assertFalse(e.parse_dmarc("v=DMARC1; p=reject; rua=postmaster@example.com")["valid"])
        with self.assertRaises(ValueError):
            e.parse_dmarc("")


class DKIM(unittest.TestCase):
    def test_key_sizes(self):
        self.assertEqual(e.rsa_bits(K2048), 2048); self.assertEqual(e.rsa_bits(K1024), 1024)
        self.assertEqual(e.parse_dkim("v=DKIM1; k=rsa; p=" + K2048)["issues"], [])
        self.assertTrue(msgs(e.parse_dkim("v=DKIM1; p=" + K1024), "warn"))

    def test_revoked_testing_bad(self):
        self.assertTrue(e.parse_dkim("v=DKIM1; p=")["revoked"])
        self.assertTrue(e.parse_dkim("v=DKIM1; t=y; p=" + K2048)["testing"])
        self.assertFalse(e.parse_dkim("v=DKIM1; k=rsa")["valid"])
        self.assertIsNone(e.rsa_bits("not base64 !!"))


class Domain(unittest.TestCase):
    def test_bad_inputs(self):
        for kw in ({"domain": "localhost"}, {"domain": "192.0.2.1"}, {"domain": "bad name.com"}, {"domain": "example.com", "selectors": ["bad sel!"]},
                   {"domain": "example.com", "selectors": ["a"] * 21}, {"domain": "example.com", "resolver": "4.4.4.4"}):
            with self.assertRaises(ValueError):
                e.check_domain(**kw)


class Protocol(unittest.TestCase):
    def test_end_to_end(self):
        out = rpc("email_auth_check.py", [call("parse_spf", {"record": "v=spf1 include:_spf.example.net ~all"}), call("parse_dmarc", {"record": "v=DMARC1; p=none"}),
                                          call("check_domain", {"domain": "192.0.2.1"}), call("parse_dkim", {"record": ""})])
        self.assertEqual(data(out[2])["all"], "~"); self.assertEqual(data(out[3])["policy"], "none")
        self.assertTrue(is_error(out[4])); self.assertTrue(is_error(out[5]))


if __name__ == "__main__":
    unittest.main()
