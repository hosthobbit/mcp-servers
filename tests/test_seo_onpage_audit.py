import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "servers")); sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import rpc, call, data, is_error
import seo_onpage_audit as a

WORDS = " ".join(["garden"] * 350)
GOOD = f"""<html lang="en"><head><title>Garden Design Services for Small Gardens</title>
<meta name="description" content="We design small gardens that look good all year, with planting plans, build support and aftercare advice.">
<link rel="canonical" href="https://example.com/"><meta name="viewport" content="width=device-width">
<meta property="og:title" content="t"><meta property="og:description" content="d"><meta property="og:image" content="i">
<script type="application/ld+json">{{"@type":"Organization"}}</script></head>
<body><h1>Garden design</h1><p>{WORDS}</p><a href="/about">About</a><a href="https://other.org" rel="nofollow">x</a><img src="a.jpg" alt="a"></body></html>"""
BAD = '<html><head><meta name="robots" content="noindex"></head><body><h1>A</h1><h1>B</h1><p>few words</p><img src="x"><img src="y"></body></html>'


class T(unittest.TestCase):
    def test_good_page_scores_high(self):
        r = a.audit(GOOD, "https://example.com/")
        self.assertGreaterEqual(r["score"], 95, r["fixes"])
        self.assertEqual(r["metrics"]["internal_links"], 1); self.assertEqual(r["metrics"]["external_links"], 1)
        self.assertEqual(r["metrics"]["nofollow_links"], 1); self.assertTrue(r["metrics"]["structured_data"])
    def test_bad_page_prioritised(self):
        r = a.audit(BAD)
        sev = [f["severity"] for f in r["fixes"]]
        self.assertEqual(sev, sorted(sev, key={"high": 0, "medium": 1, "low": 2}.get))
        issues = " | ".join(f["issue"] for f in r["fixes"])
        for k in ("Missing <title>", "noindex", "2 H1", "viewport", "alt attribute", "content"):
            self.assertIn(k, issues)
        self.assertLess(r["score"], 40)
    def test_title_and_description_lengths(self):
        r = a.audit("<title>" + "x" * 80 + "</title><meta name='description' content='" + "y" * 200 + "'>")
        t = " ".join(f["issue"] for f in r["fixes"]); self.assertIn("Title is long", t); self.assertIn("Meta description is long", t)
    def test_keyword(self):
        r = a.audit(GOOD, keyword="garden design")
        self.assertTrue(r["keyword"]["in_title"] and r["keyword"]["in_h1"] and not r["keyword"]["in_description"])
        r = a.audit(GOOD, keyword="plumbing"); self.assertTrue(any("not in title" in f["issue"] for f in r["fixes"]))
    def test_alt_coverage(self):
        r = a.audit('<img src=a alt="x"><img src=b><img src=c alt="">'); self.assertEqual(r["metrics"]["alt_coverage_percent"], 67)
    def test_bad_input(self):
        with self.assertRaises(ValueError): a.audit_html("   ")
        with self.assertRaises(ValueError): a.audit_url("ftp://x.org")
    def test_protocol(self):
        out = rpc("seo_onpage_audit.py", [call("audit_html", {"html": BAD}), call("audit_html", {"html": ""})])
        self.assertIn("fixes", data(out[2])); self.assertTrue(is_error(out[3]))
if __name__ == "__main__": unittest.main()
