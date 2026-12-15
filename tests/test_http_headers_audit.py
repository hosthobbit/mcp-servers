import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "servers"))
sys.path.insert(0, os.path.dirname(__file__))
import http_headers_audit as h
from helpers import rpc, call, data, is_error

GOOD = {"Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload", "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; object-src 'none'",
        "X-Content-Type-Options": "nosniff", "Referrer-Policy": "strict-origin-when-cross-origin", "Permissions-Policy": "camera=()",
        "Set-Cookie": ["sid=1; Secure; HttpOnly; SameSite=Lax; Path=/"], "Server": "nginx", "Content-Type": "text/html", "Content-Encoding": "br", "Cache-Control": "max-age=300", "ETag": "x"}


def by(r, name):
    return next(c for c in r["checks"] if c["check"] == name)


class Grade(unittest.TestCase):
    def test_good_site(self):
        r = h.grade_headers(GOOD)
        self.assertEqual(r["grade"], "A+"); self.assertEqual(r["compression"]["content_encoding"], "br")

    def test_empty_site_fails(self):
        r = h.grade_headers({"Server": "Apache/2.4.41", "X-Powered-By": "PHP/7.4"})
        self.assertEqual(r["grade"], "F")
        self.assertEqual(by(r, "HSTS")["status"], "missing")
        self.assertEqual(by(r, "Information disclosure")["status"], "warn")
        self.assertIn("Apache/2.4.41", by(r, "Information disclosure")["detail"])

    def test_weak_csp_and_hsts(self):
        r = h.grade_headers({"Content-Security-Policy": "script-src 'self' 'unsafe-inline' 'unsafe-eval' *", "Strict-Transport-Security": "max-age=300"})
        self.assertNotEqual(by(r, "Content-Security-Policy")["status"], "pass")
        self.assertEqual(by(r, "HSTS")["status"], "warn")
        self.assertEqual(by(h.grade_headers({"Strict-Transport-Security": "max-age=0"}), "HSTS")["status"], "fail")

    def test_cookie_flags(self):
        r = h.grade_headers({"Set-Cookie": ["a=1", "b=2; Secure; HttpOnly; SameSite=None", "c=3; HttpOnly; SameSite=None"]})
        c = {x["name"]: x for x in r["cookies"]}
        self.assertIn("missing Secure", c["a"]["issues"]); self.assertEqual(c["b"]["issues"], [])
        self.assertIn("SameSite=None requires Secure", c["c"]["issues"])

    def test_http_page_skips_hsts(self):
        self.assertEqual(by(h.grade_headers({"Server": "x"}, is_https=False), "HSTS")["status"], "n/a")

    def test_referrer_values(self):
        self.assertEqual(by(h.grade_headers({"Referrer-Policy": "unsafe-url"}), "Referrer-Policy")["status"], "fail")
        self.assertEqual(by(h.grade_headers({"Referrer-Policy": "no-referrer-when-downgrade"}), "Referrer-Policy")["status"], "warn")

    def test_raw_headers_parse(self):
        d = h.parse_raw_headers("HTTP/2 200\nstrict-transport-security: max-age=31536000\nset-cookie: a=1; Secure\nset-cookie: b=2\n")
        self.assertEqual(len(d["set-cookie"]), 2)
        self.assertEqual(h.grade_tool(raw="X-Content-Type-Options: nosniff")["checks"][3]["status"], "pass")

    def test_grade_tool_bad_input(self):
        with self.assertRaises(ValueError):
            h.grade_tool()
        with self.assertRaises(ValueError):
            h.grade_tool(headers="oops")


class Redirects(unittest.TestCase):
    def fake(self, table):
        def f(url):
            return table[url]
        return f

    def test_chain(self):
        t = {"http://example.com/": (301, {"location": "https://example.com/"}), "https://example.com/": (301, {"location": "/home"}),
             "https://example.com/home": (200, {"content-type": "text/html"})}
        r = h.audit_url("http://example.com/", self.fake(t))
        self.assertEqual(len(r["redirect_chain"]), 3); self.assertEqual(r["final_url"], "https://example.com/home")
        self.assertIn("http redirects to https (good)", r["notes"])

    def test_loop_and_too_many(self):
        loop = {"https://a.com/": (302, {"location": "https://a.com/b"}), "https://a.com/b": (302, {"location": "https://a.com/"})}
        with self.assertRaises(ValueError):
            h.audit_url("https://a.com/", self.fake(loop))
        def endless(url):
            return 302, {"location": url + "x"}
        with self.assertRaises(ValueError):
            h.audit_url("https://a.com/", endless)

    def test_downgrade_and_bad_url(self):
        t = {"https://a.com/": (302, {"location": "http://a.com/"}), "http://a.com/": (200, {})}
        self.assertTrue(any("downgrades" in n for n in h.audit_url("https://a.com/", self.fake(t))["notes"]))
        for bad in ("ftp://a.com", "example.com", ""):
            with self.assertRaises(ValueError):
                h.audit_url(bad, self.fake({}))

    def test_private_refused(self):
        with self.assertRaises(ValueError):
            h._fetch_one("http://127.0.0.1/")


class Protocol(unittest.TestCase):
    def test_end_to_end(self):
        out = rpc("http_headers_audit.py", [call("grade_headers", {"headers": GOOD}), call("audit", {"url": "http://127.0.0.1:1/"}), call("audit", {"url": "nope"})])
        self.assertEqual(data(out[2])["grade"], "A+")
        self.assertTrue(is_error(out[3])); self.assertTrue(is_error(out[4]))


if __name__ == "__main__":
    unittest.main()
