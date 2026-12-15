import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "servers")); sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import rpc, call, data, is_error
import html_meta_extract as m

HTML = """<!doctype html><html lang="en-GB"><head><meta charset="utf-8"><title> Garden  Shop </title>
<meta name="description" content="Plants and tools"><meta name="robots" content="noindex, follow">
<meta name="viewport" content="width=device-width"><link rel="canonical" href="/shop/">
<link rel="icon" href="/f.ico"><link rel="alternate" hreflang="fr" href="/fr/">
<meta property="og:title" content="OG T"><meta name="twitter:card" content="summary">
<script>var x="<h1>fake</h1>";</script></head><body><h1>Welcome</h1><h3>Skipped</h3><h2></h2>
<img src="a.jpg"><img src="b.jpg" alt=""><img src="c.jpg" alt="ok"></body></html>"""


class T(unittest.TestCase):
    def setUp(self): self.r = m.extract(HTML, "https://example.com/page")
    def test_basic_fields(self):
        r = self.r
        self.assertEqual(r["title"], "Garden Shop"); self.assertEqual(r["meta_description"], "Plants and tools")
        self.assertEqual(r["canonical"], "https://example.com/shop/"); self.assertEqual(r["lang"], "en-GB")
        self.assertEqual(r["viewport"], "width=device-width"); self.assertEqual(r["charset"], "utf-8")
    def test_robots_og_twitter_hreflang_favicon(self):
        r = self.r
        self.assertTrue(r["robots"]["noindex"]); self.assertFalse(r["robots"]["nofollow"])
        self.assertEqual(r["open_graph"]["og:title"], "OG T"); self.assertEqual(r["twitter"]["twitter:card"], "summary")
        self.assertEqual(r["hreflang"], [{"lang": "fr", "href": "https://example.com/fr/"}])
        self.assertEqual(r["favicons"][0]["href"], "https://example.com/f.ico")
    def test_headings_ignore_script_and_flag_issues(self):
        self.assertEqual([h["level"] for h in self.r["headings"]], [1, 3, 2])
        iss = " ".join(self.r["heading_issues"]); self.assertIn("skipped", iss); self.assertIn("empty h2", iss)
    def test_images(self):
        i = self.r["images"]; self.assertEqual((i["total"], i["missing_alt"], i["empty_alt_decorative"]), (3, 1, 1))
    def test_missing_everything(self):
        r = m.extract("<p>hi</p>")
        self.assertIsNone(r["title"]); self.assertIsNone(r["canonical"]); self.assertIn("no h1", r["heading_issues"])
    def test_bad_input(self):
        with self.assertRaises(ValueError): m.extract_meta()
        with self.assertRaises(ValueError): m.parse("x" * (m.MAX_HTML + 1))
        with self.assertRaises(ValueError): m.parse(None)
    def test_protocol(self):
        out = rpc("html_meta_extract.py", [call("extract_meta", {"html": HTML}), call("extract_meta", {})])
        self.assertEqual(data(out[2])["title"], "Garden Shop"); self.assertTrue(is_error(out[3]))
if __name__ == "__main__": unittest.main()
