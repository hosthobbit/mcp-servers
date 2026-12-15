import gzip, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "servers"))
sys.path.insert(0, os.path.dirname(__file__))
import robots_sitemap_check as r
from helpers import rpc, call, data, is_error

ROBOTS = """# test
User-agent: *
Disallow: /private/
Allow: /private/public.html
Disallow: /*.pdf$
Crawl-delay: 5

User-agent: Googlebot
User-agent: Bingbot
Disallow: /nogoogle/

Sitemap: https://example.com/sitemap.xml
Bogus: x
Disallow /oops
"""
NS = 'xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"'


def ok(url, ua="*"):
    return r.can_fetch_parsed(PARSED, ua, url)[0]


PARSED = r.parse_robots(ROBOTS)


class Robots(unittest.TestCase):
    def test_groups_and_sitemaps(self):
        self.assertEqual(len(PARSED["groups"]), 2)
        self.assertEqual(PARSED["groups"][1]["agents"], ["googlebot", "bingbot"])
        self.assertEqual(PARSED["sitemaps"], ["https://example.com/sitemap.xml"])
        self.assertEqual(PARSED["groups"][0]["crawl_delay"], 5.0)
        self.assertTrue(any("unknown directive" in i for i in PARSED["issues"]))
        self.assertTrue(any("not a 'field: value'" in i for i in PARSED["issues"]))

    def test_longest_match_and_wildcard(self):
        self.assertFalse(ok("https://example.com/private/x"))
        self.assertTrue(ok("https://example.com/private/public.html"))
        self.assertFalse(ok("https://example.com/files/a.pdf"))
        self.assertTrue(ok("https://example.com/files/a.pdf.html"))
        self.assertTrue(ok("https://example.com/"))

    def test_specific_group_replaces_star(self):
        self.assertFalse(ok("https://example.com/nogoogle/a", "Googlebot/2.1"))
        self.assertTrue(ok("https://example.com/private/x", "Googlebot"))  # Googlebot group has no /private rule
        self.assertTrue(ok("https://example.com/nogoogle/a", "OtherBot"))

    def test_empty_disallow_and_ties(self):
        p = r.parse_robots("User-agent: *\nDisallow:\n")
        self.assertTrue(r.can_fetch_parsed(p, "x", "https://e.com/a")[0])
        p = r.parse_robots("User-agent: *\nDisallow: /a\nAllow: /a\n")
        self.assertTrue(r.can_fetch_parsed(p, "x", "https://e.com/a")[0])
        p = r.parse_robots("User-agent: *\nDisallow: /\n")
        self.assertFalse(r.can_fetch_parsed(p, "x", "https://e.com/anything?q=1")[0])

    def test_rule_before_agent_and_bad_sitemap(self):
        p = r.parse_robots("Disallow: /x\nSitemap: /relative.xml\n")
        self.assertEqual(len(p["issues"]), 2)

    def test_bad_inputs(self):
        for u in ("ftp://x.com/", "notaurl", ""):
            with self.assertRaises(ValueError):
                r.can_fetch(u)
        with self.assertRaises(ValueError):
            r.can_fetch("https://example.com/", "  ")
        with self.assertRaises(ValueError):
            r.fetch_robots("http://127.0.0.1/")


class Sitemap(unittest.TestCase):
    def test_valid_urlset(self):
        x = f'<?xml version="1.0"?><urlset {NS}><url><loc>https://example.com/a</loc><lastmod>2026-01-31</lastmod><priority>0.8</priority></url><url><loc>https://example.com/b</loc><lastmod>2026-01-31T10:00:00+00:00</lastmod></url></urlset>'
        v = r.validate_sitemap_xml(x)
        self.assertTrue(v["valid"], v); self.assertEqual(v["entries"], 2); self.assertEqual(v["type"], "urlset")

    def test_problems(self):
        x = f'<urlset {NS}><url><loc>https://example.com/a</loc><lastmod>31/01/2026</lastmod></url><url><loc>https://example.com/a</loc><lastmod>2999-01-01</lastmod><priority>2</priority></url><url><loc>/rel</loc></url><url><loc>https://other.org/z</loc></url></urlset>'
        v = r.validate_sitemap_xml(x, sitemap_url="https://example.com/sitemap.xml")
        text = " | ".join(v["issues"])
        for needle in ("invalid <lastmod>", "in the future", "duplicate", "invalid <loc>", "different host", "<priority>"):
            self.assertIn(needle, text)

    def test_limits(self):
        urls = "".join(f"<url><loc>https://e.com/{i}</loc></url>" for i in range(50001))
        v = r.validate_sitemap_xml(f"<urlset {NS}>{urls}</urlset>")
        self.assertTrue(any("limit is 50000" in i for i in v["issues"]))
        v = r.validate_sitemap_xml(f'<urlset {NS}><url><loc>https://e.com/</loc></url></urlset>', declared_bytes=60_000_000)
        self.assertTrue(any("50 MB" in i for i in v["issues"]))

    def test_index(self):
        x = f'<sitemapindex {NS}><sitemap><loc>https://e.com/s1.xml</loc><lastmod>2026-01</lastmod></sitemap></sitemapindex>'
        v = r.validate_sitemap_xml(x)
        self.assertEqual(v["type"], "sitemap index"); self.assertEqual(v["child_sitemaps"], ["https://e.com/s1.xml"]); self.assertTrue(v["valid"])

    def test_bad_xml(self):
        for bad in ("<urlset", "<html></html>", '<!DOCTYPE x [<!ENTITY a "b">]><urlset></urlset>'):
            with self.assertRaises(ValueError):
                r.validate_sitemap_xml(bad)
        self.assertIn("namespace", " ".join(r.validate_sitemap_xml("<urlset><url><loc>https://e.com/</loc></url></urlset>")["issues"]))

    def test_gzip_inflate(self):
        raw = b"<urlset/>"
        self.assertEqual(r._inflate(gzip.compress(raw), "https://e.com/s.xml.gz", {}), raw)


class Protocol(unittest.TestCase):
    def test_end_to_end(self):
        out = rpc("robots_sitemap_check.py", [call("can_fetch_text", {"robots_txt": ROBOTS, "url": "https://example.com/private/a", "user_agent": "OtherBot"}),
                                              call("validate_sitemap_text", {"xml": "<nope"}), call("fetch_robots", {"site": "http://127.0.0.1"}), call("validate_sitemap", {"url": "https://example.com/s.xml", "max_children": 9})])
        self.assertFalse(data(out[2])["allowed"]); self.assertTrue(is_error(out[3])); self.assertTrue(is_error(out[4])); self.assertTrue(is_error(out[5]))


if __name__ == "__main__":
    unittest.main()
