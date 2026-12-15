import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "servers")); sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import rpc, call, data, is_error
import link_checker as lc

HTML = """<a href="/a">A</a><a href="/a#frag">dup</a><a href="b.html">B</a><a href="https://other.org/x">ext</a>
<a href="mailto:x@y.z">m</a><a href="#top">t</a><a href="javascript:void(0)">j</a><a href="https://WWW.example.com/c">C</a>"""
FAKE = {"https://example.com/a": {"status": 200, "final_url": "https://example.com/a", "hops": 0, "error": None},
        "https://example.com/b.html": {"status": 404, "final_url": "https://example.com/b.html", "hops": 0, "error": None},
        "https://www.example.com/c": {"status": 200, "final_url": "https://example.com/c2", "hops": 1, "error": None},
        "https://other.org/x": {"status": 403, "final_url": "https://other.org/x", "hops": 0, "error": None}}


class T(unittest.TestCase):
    def setUp(self):
        self.orig = lc.probe; lc.probe = lambda u: FAKE.get(u) or {"status": None, "final_url": u, "hops": 0, "error": "Timeout: x"}
    def tearDown(self): lc.probe = self.orig
    def test_collect_same_host_default(self):
        links, sk = lc.collect(HTML, "https://example.com/")
        self.assertEqual([l["url"] for l in links], ["https://example.com/a", "https://example.com/b.html", "https://www.example.com/c"])
        self.assertEqual(sk["external_excluded"], 1); self.assertEqual(sk["fragment_only"], 1); self.assertEqual(sk["non_http"], 2)
    def test_collect_external_and_no_base(self):
        links, _ = lc.collect(HTML, "https://example.com/", True); self.assertEqual(len(links), 4)
        links, sk = lc.collect(HTML, None); self.assertEqual([l["url"] for l in links], ["https://other.org/x", "https://www.example.com/c"])
        self.assertEqual(sk["unresolvable_relative"], 3)
    def test_check_page_states_and_order(self):
        r = lc.check_page("https://example.com/", html=HTML, include_external=True)
        st = {x["url"]: x["state"] for x in r["results"]}
        self.assertEqual(st["https://example.com/b.html"], "broken"); self.assertEqual(st["https://other.org/x"], "blocked")
        self.assertEqual(st["https://www.example.com/c"], "redirected"); self.assertEqual(st["https://example.com/a"], "ok")
        self.assertEqual(r["results"][0]["state"], "broken"); self.assertEqual(r["counts"]["ok"], 1)
    def test_slow_flag_and_error(self):
        c = lc.classify("u", {"status": 200, "final_url": "u", "hops": 0, "error": None}, 5.0)
        self.assertEqual(c["state"], "ok"); self.assertIn("slow", c["flags"][0])
        self.assertEqual(lc.classify("u", {"status": None, "final_url": "u", "hops": 0, "error": "boom"}, 0.1)["state"], "broken")
    def test_cap_and_bad_input(self):
        with self.assertRaises(ValueError): lc.check_links([f"https://example.com/{i}" for i in range(51)])
        with self.assertRaises(ValueError): lc.check_links([])
        with self.assertRaises(ValueError): lc.check_links(["ftp://x.org/a"])
        with self.assertRaises(ValueError): lc.extract_links(html="<a href='/'>x</a>", limit=0)
    def test_ssrf_blocked_probe(self):
        lc.probe = self.orig
        r = lc.probe("http://127.0.0.1/x")
        self.assertIsNone(r["status"]); self.assertIn("blocked", r["error"])
    def test_protocol(self):
        out = rpc("link_checker.py", [call("extract_links", {"html": HTML, "url": "https://example.com/"}), call("check_links", {"urls": []})])
        self.assertEqual(data(out[2])["found"], 3); self.assertTrue(is_error(out[3]))
if __name__ == "__main__": unittest.main()
