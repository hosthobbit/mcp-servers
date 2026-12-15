import json, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "servers")); sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import rpc, call, data, is_error
import schema_jsonld_validate as v


def msgs(r, sev=None):
    return [i["message"] for b in r["blocks"] for i in b["issues"] if sev is None or i["severity"] == sev]


class T(unittest.TestCase):
    def test_syntax_error_with_trailing_comma(self):
        r = v.validate_jsonld('{"@context":"https://schema.org","@type":"Organization","name":"A",}')
        self.assertFalse(r["blocks"][0]["valid_json"]); self.assertIn("trailing comma", msgs(r)[0]); self.assertFalse(r["ok"])
    def test_valid_organization(self):
        r = v.validate_jsonld(json.dumps({"@context": "https://schema.org", "@type": "Organization", "name": "A", "url": "https://a.com",
                                          "logo": "https://a.com/l.png", "sameAs": ["https://x.com/a"], "contactPoint": {"@type": "ContactPoint"}, "address": "1 Road"}))
        self.assertTrue(r["ok"], r); self.assertEqual(r["totals"]["warning"], 0)
    def test_missing_required_and_recommended(self):
        r = v.validate_jsonld('{"@context":"https://schema.org","@type":"LocalBusiness","name":"Cafe"}')
        self.assertIn("LocalBusiness: missing required property 'address'", msgs(r, "error"))
        self.assertTrue(any("telephone" in m for m in msgs(r, "warning")))
    def test_product_offer_checks(self):
        r = v.validate_jsonld('{"@context":"https://schema.org","@type":"Product","name":"P","offers":{"@type":"Offer","price":"5"}}')
        self.assertIn("Offer missing priceCurrency", msgs(r, "error"))
        r = v.validate_jsonld('{"@context":"https://schema.org","@type":"Product","name":"P"}')
        self.assertTrue(any("at least one of" in m for m in msgs(r, "error")))
    def test_faq_breadcrumb_graph(self):
        g = {"@context": "https://schema.org", "@graph": [
            {"@type": "FAQPage", "mainEntity": [{"@type": "Question", "name": "Q?"}]},
            {"@type": "BreadcrumbList", "itemListElement": [{"@type": "ListItem", "name": "Home"}, {"@type": "ListItem", "position": 2, "name": "B"}]},
            {"@type": "WebSite", "url": "/relative"}]}
        r = v.validate_jsonld(json.dumps(g)); m = msgs(r)
        self.assertTrue(any("acceptedAnswer" in x for x in m)); self.assertTrue(any("missing position" in x for x in m))
        self.assertTrue(any("not an absolute URL" in x for x in m)); self.assertEqual(r["blocks"][0]["types"], ["FAQPage", "BreadcrumbList", "WebSite"])
    def test_context_dates_aliases_unknown(self):
        r = v.validate_jsonld('{"@type":"BlogPosting","headline":"H","datePublished":"yesterday"}')
        m = msgs(r); self.assertTrue(any("@context" in x for x in m)); self.assertTrue(any("ISO 8601" in x for x in m))
        r = v.validate_jsonld('{"@context":"https://schema.org","@type":"Recipe","name":"x"}'); self.assertTrue(any("not in the built-in table" in x for x in msgs(r, "info")))
    def test_html_extraction_and_bad_input(self):
        html = '<script type="application/ld+json">{"@context":"https://schema.org","@type":"WebSite","url":"https://a.com"}</script><script type="application/ld+json">{bad}</script><script>var a=1</script>'
        r = v.validate_html(html=html); self.assertEqual(r["blocks_found"], 2); self.assertTrue(r["blocks"][0]["valid_json"]); self.assertFalse(r["blocks"][1]["valid_json"])
        self.assertEqual(v.validate_html(html="<p>none</p>")["blocks_found"], 0)
        with self.assertRaises(ValueError): v.validate_jsonld(123)
        with self.assertRaises(ValueError): v.validate_html()
    def test_protocol(self):
        out = rpc("schema_jsonld_validate.py", [call("validate_jsonld", {"jsonld": "[]"}), call("validate_jsonld", {})])
        self.assertFalse(data(out[2])["ok"]); self.assertTrue(is_error(out[3]))
if __name__ == "__main__": unittest.main()
