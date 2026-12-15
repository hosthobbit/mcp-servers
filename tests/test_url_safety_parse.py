import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "servers"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import url_safety_parse as U
from helpers import rpc, call, data, is_error


def codes(url, brands=None):
    return [f["code"] for f in U.red_flags(url, brands)["red_flags"]]


class Parse(unittest.TestCase):
    def test_parts(self):
        r = U.parse_url("https://user:pw@Example.com:8443/a/b?x=1&utm_source=n#frag")
        self.assertEqual((r["scheme"], r["host"], r["port"], r["path"], r["fragment"]), ("https", "example.com", 8443, "/a/b", "frag"))
        self.assertTrue(r["userinfo_present"]); self.assertNotIn("pw", str(r))
        self.assertEqual([(p["name"], p["tracking"]) for p in r["query_params"]], [("x", False), ("utm_source", True)])

    def test_no_scheme_and_bad_input(self):
        self.assertEqual(U.parse_url("example.com/x")["host"], "example.com")
        for bad in ("", "   ", None, 5, "http://[::1", "x" * 30000, "http://a:99999999/"):
            with self.assertRaises(ValueError): U.parse_url(bad)


class Tracking(unittest.TestCase):
    def test_strip(self):
        r = U.strip_tracking("https://e.com/p?a=1&utm_medium=x&fbclid=Z&gclid=1&mc_eid=9&b=2#top")
        self.assertEqual(r["url"], "https://e.com/p?a=1&b=2#top")
        self.assertEqual(r["removed"], ["utm_medium", "fbclid", "gclid", "mc_eid"])
        self.assertEqual(U.strip_tracking("https://e.com/p?utm_source=a")["url"], "https://e.com/p")
        self.assertFalse(U.strip_tracking("https://e.com/p")["changed"])


class Normalise(unittest.TestCase):
    def test_normalise(self):
        n = U.normalise_url("HTTP://Example.COM:80/a/./b/../c%7e?b=2&a=1#f")["normalised"]
        self.assertEqual(n, "http://example.com/a/c~?a=1&b=2#f")
        self.assertEqual(U.normalise_url("https://example.com")["normalised"], "https://example.com/")
        self.assertEqual(U.normalise_url("https://Bücher.example/")["normalised"], "https://xn--bcher-kva.example/")

    def test_same_url(self):
        self.assertTrue(U.same_url("https://E.com:443/a?b=1&a=2&utm_source=x#h", "https://e.com/a?a=2&b=1")["same"])
        self.assertFalse(U.same_url("https://e.com/a/", "https://e.com/a")["same"])
        self.assertFalse(U.same_url("https://e.com/a?x=1", "https://e.com/a?x=2")["same"])
        self.assertFalse(U.same_url("https://e.com/a#1", "https://e.com/a#2", ignore_fragment=False)["same"])


class Flags(unittest.TestCase):
    def test_clean_url(self):
        r = U.red_flags("https://www.example.com/page")
        self.assertEqual(r["red_flags"], []); self.assertIn("not safe", r["note"].lower() + " not safe")

    def test_userinfo_ip_port_scheme(self):
        self.assertIn("userinfo", codes("https://example.com@evil.test/"))
        self.assertIn("ip-literal", codes("https://203.0.113.5/x"))
        self.assertIn("obfuscated-ip", codes("http://2130706433/"))
        self.assertIn("odd-port", codes("https://example.com:8443/"))
        self.assertIn("dangerous-scheme", codes("javascript:alert(1)"))
        self.assertIn("very-long", codes("https://example.com/" + "a" * 2100))
        self.assertIn("many-subdomains", codes("https://a.b.c.d.e.test/"))

    def test_homograph(self):
        self.assertIn("mixed-script", codes("https://pаypal.com/"))          # Cyrillic a inside Latin
        self.assertIn("whole-script-confusable", codes("https://аррӏе.com/"))
        self.assertIn("punycode", codes("https://xn--bcher-kva.example/"))

    def test_brand_lookalikes(self):
        b = ["example.com"]
        self.assertEqual(codes("https://login.example.com/", b), [])
        for u in ("https://exarnple.com", "https://examp1e-login.net", "https://example.com.evil.test/", "https://exampel.com", "https://example-support.org"):
            self.assertIn("brand-lookalike", codes(u, b), u)
        self.assertEqual(codes("https://unrelated-site.org", b), [])
        with self.assertRaises(ValueError): U.red_flags("https://x.com", ["notadomain"])
        with self.assertRaises(ValueError): U.red_flags("https://x.com", [5])


class Protocol(unittest.TestCase):
    def test_end_to_end(self):
        out = rpc("url_safety_parse.py", [call("red_flags", {"url": "https://example.com@evil.test", "brand_domains": ["example.com"]}),
                                          call("same_url", {"a": "http://a.com", "b": "http://A.com/"}), call("strip_tracking", {"url": "http://a.com/?fbclid=1"}),
                                          call("parse_url", {"url": ""})])
        self.assertEqual(data(out[2])["verdict"], "high risk"); self.assertTrue(data(out[3])["same"])
        self.assertEqual(data(out[4])["url"], "http://a.com/"); self.assertTrue(is_error(out[5]))


if __name__ == "__main__":
    unittest.main()
