import os, sys, unittest
from unittest import mock
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "servers")); sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import rpc, call, data, is_error
import wp_org_info as w

PLUGIN = {"name": "Demo", "slug": "demo", "version": "2.1.0", "tested": "6.9", "requires": "5.8", "requires_php": "7.4",
          "last_updated": "2026-01-02 1:00pm GMT", "active_installs": 100000, "rating": 90, "num_ratings": 12}
CLOSED = {"error": "closed", "name": "Gone", "slug": "gone", "description": "This plugin has been closed as of May 1, 2025 and is not available for download. Reason: Security Issue.",
          "closed": True, "closed_date": "2025-05-01", "reason": "security-issue"}
CORE = {"offers": [{"response": "upgrade", "version": "7.2", "php_version": "7.4", "mysql_version": "5.5.5"},
                   {"response": "autoupdate", "version": "7.2", "php_version": "7.4"},
                   {"response": "autoupdate", "version": "6.9.12", "php_version": "7.2.24"},
                   {"response": "autoupdate", "version": "6.8.13", "php_version": "7.2.24"}]}


def fake(table):
    def get(url, **kw):
        for key, (st, obj) in table.items():
            if key in url:
                import json
                return st, {}, json.dumps(obj).encode()
        raise AssertionError("unexpected url " + url)
    return get


class T(unittest.TestCase):
    def test_version_compare(self):
        self.assertEqual(w.compare("1.9", "1.10"), "behind"); self.assertEqual(w.compare("2.0", "2"), "up_to_date")
        self.assertEqual(w.compare("6.5.1", "6.5"), "ahead"); self.assertEqual(w.compare("2.0-beta1", "2.0"), "behind")
        self.assertEqual(w.compare("v1.2.3", "1.2.3"), "up_to_date")
        with self.assertRaises(ValueError): w.compare("abc", "1.0")

    def test_plugin_open(self):
        with mock.patch.object(w._http, "get", fake({"request[slug]=demo": (200, PLUGIN)})):
            r = w.plugin_info("Demo")
        self.assertEqual(r["status"], "open"); self.assertEqual(r["tested_up_to"], "6.9"); self.assertEqual(r["rating_out_of_5"], 4.5)
        self.assertEqual(r["requires_php"], "7.4")

    def test_plugin_closed_and_missing(self):
        with mock.patch.object(w._http, "get", fake({"slug]=gone": (404, CLOSED)})):
            r = w.plugin_info("gone")
        self.assertEqual(r["status"], "closed"); self.assertIn("CLOSED", r["message"]); self.assertEqual(r["closed_date"], "2025-05-01")
        with mock.patch.object(w._http, "get", fake({"slug]=nope": (404, {"error": "Plugin not found."})})):
            r = w.plugin_info("nope")
        self.assertFalse(r["found"]); self.assertEqual(r["status"], "not_found")

    def test_theme(self):
        t = {"name": "T", "version": "1.6", "requires": "6.4", "requires_php": "7.0", "last_updated": "2026-08-19", "active_installs": 500000, "rating": 76}
        with mock.patch.object(w._http, "get", fake({"theme_information": (200, t)})):
            self.assertEqual(w.theme_info("t")["version"], "1.6")
        with mock.patch.object(w._http, "get", fake({"theme_information": (404, {"error": "Theme not found"})})):
            self.assertFalse(w.theme_info("x")["found"])

    def test_core_and_compare(self):
        with mock.patch.object(w._http, "get", fake({"version-check": (200, CORE)})):
            self.assertEqual(w.latest_core()["latest_version"], "7.2")
            r = w.compare_versions("6.9.5", kind="core")
            self.assertEqual(r["result"], "behind"); self.assertEqual(r["latest_in_same_branch"], "6.9.12")
            self.assertEqual(w.compare_versions("7.2", kind="core")["result"], "up_to_date")

    def test_compare_plugin(self):
        with mock.patch.object(w._http, "get", fake({"slug]=demo": (200, PLUGIN)})):
            self.assertEqual(w.compare_versions("2.0.9", "demo")["result"], "behind")
            self.assertEqual(w.compare_versions("2.1.0", "demo")["result"], "up_to_date")
        with mock.patch.object(w._http, "get", fake({"slug]=gone": (404, CLOSED)})):
            self.assertEqual(w.compare_versions("1.0", "gone")["result"], "closed")

    def test_bad_input(self):
        for bad in ("", "../x", "A B", "x" * 200):
            with self.assertRaises(ValueError): w.plugin_info(bad)
        with self.assertRaises(ValueError): w.compare_versions("1.0")             # slug missing
        with self.assertRaises(ValueError): w.compare_versions("1.0", "x", kind="other")
        with self.assertRaises(ValueError): w.compare_versions("not-a-version", "x")

    def test_protocol(self):
        out = rpc("wp_org_info.py", [{"method": "tools/list"}, call("plugin_info", {"slug": "../bad"}), call("compare_versions", {})])
        self.assertEqual({t["name"] for t in out[2]["result"]["tools"]}, {"plugin_info", "theme_info", "latest_core", "compare_versions"})
        self.assertTrue(is_error(out[3])); self.assertTrue(is_error(out[4]))


if __name__ == "__main__": unittest.main()
