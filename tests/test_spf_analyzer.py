import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "servers"))
sys.path.insert(0, os.path.dirname(__file__))
import spf_analyzer as a
import _dns
from helpers import rpc, call, data, is_error

ZONE = {
    "example.com": ["v=spf1 include:a.example.net include:b.example.net mx -all"],
    "a.example.net": ["v=spf1 a mx include:c.example.net ip4:192.0.2.0/24 ~all"],
    "b.example.net": ["v=spf1 ip4:198.51.100.0/24 ip6:2001:db8::/32 -all"],
    "c.example.net": ["v=spf1 a:x.example.org ptr -all"],
}


def mocked(zone, calls=None):
    def fake(domain, resolver="1.1.1.1"):
        if calls is not None:
            calls.append(domain)
        if domain in zone:
            return zone[domain]
        if domain == "boom.example.net":
            raise _dns.DNSError("timeout")
        return []
    return fake


def msgs(r, level):
    return [i["message"] for i in r["issues"] if i["level"] == level]


class Base(unittest.TestCase):
    def setUp(self):
        self.orig = a.fetch_txt

    def tearDown(self):
        a.fetch_txt = self.orig

    def use(self, zone=ZONE, calls=None):
        a.fetch_txt = mocked(zone, calls)


class Parse(Base):
    def test_terms_and_modifiers(self):
        r = a.parse_spf("v=spf1 ip4:192.0.2.0/24 -a:mail.example.com/28//64 +mx ?exists:%{i}.example.org include:_spf.example.net redirect=_spf.example.org exp=why.example.com ~all")
        self.assertTrue(r["valid"])
        by = {(t["qualifier"], t["mechanism"]): t for t in r["terms"]}
        self.assertEqual(by[("-", "a")]["value"], "mail.example.com"); self.assertEqual(by[("-", "a")]["cidr"], {"ipv4": "28", "ipv6": "64"})
        self.assertEqual(r["modifiers"]["redirect"], "_spf.example.org"); self.assertEqual(r["all_qualifier"], "~")

    def test_quoted_strings_joined_and_errors(self):
        r = a.parse_spf('"v=spf1 ip4:192.0.2.1 " "include:_spf.example.net -all"')
        self.assertEqual([t["mechanism"] for t in r["terms"]], ["ip4", "include", "all"])
        bad = a.parse_spf("v=spf1 ip4:300.1.1.1 bogus:x include: -all")
        self.assertFalse(bad["valid"]); self.assertEqual(len(msgs(bad, "error")), 3)
        for x in ("", "hello", "v=spf2 -all"):
            with self.assertRaises(ValueError):
                a.parse_spf(x)


class Count(Base):
    def test_offline_counts_text_only_and_says_so(self):
        r = a.count_lookups("v=spf1 include:a.example.net include:b.example.net mx a ptr exists:x.example.org redirect=r.example.org")
        self.assertEqual(r["mode"], "offline"); self.assertEqual(r["lookups"], 7); self.assertEqual(r["breakdown"]["include"], 2)
        self.assertIn("NOT followed", r["offline_note"]); self.assertTrue(any("MX hosts" in m for m in msgs(r, "info")))
        self.assertEqual(a.count_lookups("v=spf1 redirect=r.example.org -all")["lookups"], 0)

    def test_offline_never_calls_dns(self):
        def boom(*x, **k):
            raise AssertionError("network used")
        a.fetch_txt = boom
        a.count_lookups("v=spf1 include:a.example.net -all"); a.lint("v=spf1 include:a.example.net -all"); a.flatten_preview("v=spf1 include:a.example.net -all")

    def test_resolved_recursive(self):
        calls = []; self.use(calls=calls)
        r = a.count_lookups(ZONE["example.com"][0], domain="example.com", resolve=True)
        # includes a,b + mx = 3 ; a.example.net: a mx include c = 3 ; c: a ptr = 2 ; b: 0
        self.assertEqual(r["lookups"], 8); self.assertEqual(r["mode"], "resolved"); self.assertFalse(r["over_limit"])
        self.assertEqual(sorted(calls), ["a.example.net", "b.example.net", "c.example.net"]); self.assertEqual(r["dns_queries_made"], 3)
        self.assertEqual(r["depth_reached"], 2)
        self.assertTrue(any("little room" in m for m in msgs(r, "warn")))

    def test_over_limit(self):
        self.use({"example.com": []})
        rec = "v=spf1 " + " ".join(f"a:h{i}.example.com" for i in range(11)) + " -all"
        r = a.count_lookups(rec)
        self.assertTrue(r["over_limit"]); self.assertTrue(any("limit is 10" in m for m in msgs(r, "error")))

    def test_cycle_guard(self):
        self.use({"a.example.com": ["v=spf1 include:b.example.com -all"], "b.example.com": ["v=spf1 include:a.example.com -all"]})
        r = a.count_lookups("v=spf1 include:b.example.com -all", domain="a.example.com", resolve=True)
        self.assertTrue(any("loop" in m for m in msgs(r, "error")))
        r = a.count_lookups("v=spf1 include:example.com -all", domain="example.com", resolve=True)
        self.assertTrue(any("loop" in m for m in msgs(r, "error")))

    def test_depth_cap_of_10(self):
        zone = {f"d{i}.example.com": [f"v=spf1 include:d{i + 1}.example.com -all"] for i in range(20)}
        self.use(zone)
        r = a.count_lookups("v=spf1 include:d0.example.com -all", resolve=True)
        self.assertTrue(r["truncated"]); self.assertEqual(r["depth_reached"], 10)
        self.assertTrue(any("depth cap" in m for m in msgs(r, "warn")))

    def test_query_budget(self):
        zone = {f"h{i}.example.com": ["v=spf1 -all"] for i in range(40)}
        self.use(zone)
        r = a.count_lookups("v=spf1 " + " ".join(f"include:h{i}.example.com" for i in range(40)) + " -all", resolve=True)
        self.assertEqual(r["dns_queries_made"], 30); self.assertTrue(r["truncated"])

    def test_missing_error_multiple_and_redirect(self):
        self.use({"m.example.com": ["v=spf1 -all", "v=spf1 +all"], "r.example.com": ["v=spf1 a -all"]})
        r = a.count_lookups("v=spf1 include:gone.example.com include:boom.example.net include:m.example.com redirect=r.example.com", resolve=True)
        self.assertTrue(any("no SPF record" in m for m in msgs(r, "error"))); self.assertTrue(any("2 SPF records" in m for m in msgs(r, "error")))
        self.assertTrue(any("could not fetch" in m for m in msgs(r, "warn")))
        r = a.count_lookups("v=spf1 redirect=r.example.com", resolve=True)
        self.assertEqual(r["lookups"], 2)

    def test_bad_args(self):
        with self.assertRaises(ValueError):
            a.count_lookups("v=spf1 -all", resolve=True, resolver="4.4.4.4")
        with self.assertRaises(ValueError):
            a.count_lookups("v=spf1 -all", domain="bad name", resolve=True)


class Lint(Base):
    def test_all_qualifiers(self):
        self.assertTrue(any("+all" in m for m in msgs(a.lint("v=spf1 +all"), "error")))
        self.assertTrue(any("+all" in m for m in msgs(a.lint("v=spf1 all"), "error")))
        self.assertTrue(any("?all" in m for m in msgs(a.lint("v=spf1 ?all"), "warn")))
        self.assertTrue(any("~all" in m for m in msgs(a.lint("v=spf1 ~all"), "info")))
        self.assertTrue(any("-all" in m for m in msgs(a.lint("v=spf1 -all"), "info")))
        self.assertTrue(any("no 'all'" in m for m in msgs(a.lint("v=spf1 mx"), "warn")))

    def test_duplicates_ptr_after_all(self):
        r = a.lint("v=spf1 ip4:192.0.2.1 ip4:192.0.2.1 include:x.example.com include:x.example.com ptr -all mx")
        w = " | ".join(msgs(r, "warn"))
        for needle in ("duplicate mechanism ip4", "same include", "ptr is discouraged", "after 'all'"):
            self.assertIn(needle, w)

    def test_multiple_records_and_long_string(self):
        r = a.lint("v=spf1 -all\nv=spf1 mx -all")
        self.assertTrue(any("2 SPF records" in m for m in msgs(r, "error")))
        long = "v=spf1 " + " ".join(f"ip4:192.0.2.{i}" for i in range(1, 30)) + " " + " ".join(f"ip4:198.51.100.{i}" for i in range(1, 25)) + " -all"
        self.assertGreater(len(long), 255)
        r = a.lint(long)
        self.assertTrue(any("over 255" in i["message"] for i in r["issues"])); self.assertTrue(any("450" in m for m in msgs(r, "warn")))
        r = a.lint('"' + "v=spf1 " + "ip4:192.0.2.1 " * 20 + '-all"')
        self.assertTrue(any("quoted string is over 255" in i["message"] for i in r["issues"]))

    def test_over_ten_lookups(self):
        rec = "v=spf1 " + " ".join(f"include:h{i}.example.com" for i in range(11)) + " -all"
        r = a.lint(rec)
        self.assertGreaterEqual(r["errors"], 1); self.assertTrue(any("limit is 10" in m for m in msgs(r, "error"))); self.assertEqual(r["lookup_mode"], "offline")

    def test_resolved_lint(self):
        self.use()
        r = a.lint(ZONE["example.com"][0], domain="example.com", resolve=True)
        self.assertEqual((r["lookups"], r["lookup_mode"]), (8, "resolved"))


class Flatten(Base):
    def test_offline_lists_own_ranges_only(self):
        r = a.flatten_preview("v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 include:a.example.net mx -all")
        self.assertEqual([x["range"] for x in r["ip4"]], ["192.0.2.0/24"]); self.assertEqual(r["ip6_total"], 1)
        self.assertTrue(any("not followed offline" in x for x in r["not_flattened"])); self.assertTrue(any(x.startswith("mx") for x in r["not_flattened"]))
        self.assertIn("fragile", r["warning"])

    def test_resolved_collects_nested(self):
        self.use()
        r = a.flatten_preview(ZONE["example.com"][0], domain="example.com", resolve=True)
        self.assertEqual(sorted(x["range"] for x in r["ip4"]), ["192.0.2.0/24", "198.51.100.0/24"]); self.assertEqual(r["ip6"][0]["range"], "2001:db8::/32")
        self.assertTrue(any("ptr" in x for x in r["not_flattened"]))
        self.assertTrue(r["preview_record"].startswith("v=spf1 ip4:192.0.2.0/24")); self.assertTrue(r["preview_record"].endswith("-all"))

    def test_cap_50(self):
        rec = "v=spf1 " + " ".join(f"ip4:192.0.2.{i % 250}/32" for i in range(80)) + " -all"
        r = a.flatten_preview(rec)
        self.assertEqual(len(r["ip4"]), 50); self.assertEqual(r["ip4_total"], 80); self.assertEqual(r["more_not_shown"], 30)


class Protocol(unittest.TestCase):
    def test_end_to_end_offline(self):
        rec = "v=spf1 ip4:192.0.2.0/24 include:_spf.example.net ~all"
        out = rpc("spf_analyzer.py", [call("parse_spf", {"record": rec}), call("count_lookups", {"record": rec}), call("lint", {"record": rec}),
                                      call("flatten_preview", {"record": rec}), call("parse_spf", {"record": "nothing"}), call("count_lookups", {"record": rec, "resolver": "9.9.9.9", "resolve": True, "domain": "bad name"})])
        self.assertEqual(data(out[2])["all_qualifier"], "~"); self.assertEqual(data(out[3])["lookups"], 1); self.assertIn("minimum", str(data(out[4])["issues"]))
        self.assertEqual(data(out[5])["ip4"][0]["range"], "192.0.2.0/24"); self.assertTrue(is_error(out[6])); self.assertTrue(is_error(out[7]))


if __name__ == "__main__":
    unittest.main()
