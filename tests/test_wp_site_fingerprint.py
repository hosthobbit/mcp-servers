import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "servers")); sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import rpc, call, data, is_error
import wp_site_fingerprint as w

WP = """<html><head><meta name="generator" content="WordPress 6.4.2" />
<link rel="alternate" type="application/rss+xml" href="https://e.com/feed/" />
<link rel='https://api.w.org/' href='https://e.com/wp-json/' />
<link rel="pingback" href="https://e.com/xmlrpc.php">
<link rel='stylesheet' href='https://e.com/wp-content/themes/twentytwentyfour/style.css?ver=1.2' />
<link rel='stylesheet' href='https://e.com/wp-content/plugins/contact-form-7/includes/css/styles.css?ver=5.8.4&#038;x=1' />
<script src="https://e.com/wp-content/plugins/contact-form-7/includes/js/index.js?ver=5.8.4"></script>
<script src="https://e.com/wp-content/plugins/seo-thing/a.js"></script>
<script src="https://e.com/wp-includes/js/wp-emoji-release.min.js?ver=6.4.2"></script>
</head><body>{"u":"https:\\/\\/e.com\\/wp-content\\/plugins\\/json-plugin\\/x.js?ver=2.0"}</body></html>"""
PLAIN = "<html><head><title>Hand made</title></head><body><p>Static site with /content/ folder</p></body></html>"


class T(unittest.TestCase):
    def test_wordpress_detected(self):
        r = w.fingerprint(WP)
        self.assertTrue(r["is_wordpress"]); self.assertEqual(r["confidence"], "high")
        self.assertEqual(r["core_version"]["version"], "6.4.2")
        self.assertEqual(r["theme"], [{"slug": "twentytwentyfour", "versions_seen": ["1.2"]}])
    def test_plugins_and_versions(self):
        p = {x["slug"]: x["versions_seen"] for x in w.fingerprint(WP)["plugins"]}
        self.assertEqual(p["contact-form-7"], ["5.8.4"]); self.assertIsNone(p["seo-thing"]); self.assertEqual(p["json-plugin"], ["2.0"])
    def test_discovery_links(self):
        d = w.fingerprint(WP)["discovery"]
        self.assertTrue(d["rest_api_link"]); self.assertTrue(d["pingback_link"]); self.assertEqual(d["feeds"], ["https://e.com/feed/"])
    def test_not_wordpress(self):
        r = w.fingerprint(PLAIN); self.assertFalse(r["is_wordpress"]); self.assertEqual(r["confidence"], "none"); self.assertEqual(r["plugins"], [])
    def test_hidden_generator_headers_only(self):
        r = w.fingerprint("<html></html>", {"Link": "<https://e.com/wp-json/>; rel=\"https://api.w.org/\"", "X-Pingback": "https://e.com/xmlrpc.php"})
        self.assertTrue(r["is_wordpress"]); self.assertIsNone(r["core_version"])
    def test_bad_input_and_notes(self):
        with self.assertRaises(ValueError): w.fingerprint_html("  ")
        with self.assertRaises(ValueError): w.fingerprint_html("<p>x</p>", headers=[1])
        with self.assertRaises(ValueError): w.fingerprint_url("file:///etc/passwd")
        self.assertIn("own or administer", w.fingerprint(WP)["notes"][0])
    def test_protocol(self):
        out = rpc("wp_site_fingerprint.py", [call("fingerprint_html", {"html": WP}), call("fingerprint_html", {})])
        self.assertTrue(data(out[2])["is_wordpress"]); self.assertTrue(is_error(out[3]))
if __name__ == "__main__": unittest.main()
