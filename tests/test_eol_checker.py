import datetime, json, os, sys, unittest
from unittest import mock
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "servers")); sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import rpc, call, data, is_error
import eol_checker as e

TODAY = datetime.date(2026, 6, 1)
PHP = [{"cycle": "8.4", "eol": "2028-12-31", "support": "2026-12-31", "latest": "8.4.1", "lts": False},
       {"cycle": "8.3", "eol": "2027-12-31", "support": "2025-12-31", "latest": "8.3.9", "lts": False},
       {"cycle": "8.2", "eol": "2026-07-15", "support": "2024-12-31", "latest": "8.2.9", "lts": False},
       {"cycle": "7.4", "eol": "2022-11-28", "support": "2021-11-28", "latest": "7.4.33", "lts": False}]
NODE = [{"cycle": "22", "eol": "2027-04-30", "support": "2025-10-21", "latest": "22.1.0", "lts": "2024-10-29"},
        {"cycle": "6", "eol": True, "latest": "6.17.1"}, {"cycle": "30", "eol": False, "latest": "30.0.0"}]


def fake(table):
    def get(url, **kw):
        for k, (st, obj) in table.items():
            if url.endswith("/" + k + ".json"):
                return st, {}, (obj if isinstance(obj, bytes) else json.dumps(obj).encode())
        raise AssertionError(url)
    return get


class T(unittest.TestCase):
    def test_status_and_cycle_matching(self):
        st = lambda v: e.check_one(PHP, v, TODAY)
        self.assertEqual(st("8.4.2")["status"], "supported")
        self.assertEqual(st("8.3.10")["status"], "security-only")
        self.assertEqual(st("8.2.0")["status"], "security-only"); self.assertEqual(st("8.2.0")["eol"], "2026-07-15")
        r = st("7.4.33"); self.assertEqual(r["status"], "EOL"); self.assertIn("2022-11-28", r["message"])
        self.assertEqual(st("9.9")["status"], "unknown")
        self.assertEqual(e.check_one(NODE, "6.1.0", TODAY)["status"], "EOL")      # eol: true
        self.assertEqual(e.check_one(NODE, "30.1", TODAY)["status"], "supported")  # eol: false
        self.assertEqual(e.check_one(PHP, "8.20.1", TODAY)["status"], "unknown")   # 8.20 must not match cycle 8.2
    def test_product_eol_and_404(self):
        with mock.patch.object(e._http, "get", fake({"php": (200, PHP), "nope": (404, b"<html>not found</html>")})):
            r = e.product_eol("PHP")
            self.assertEqual(r["product"], "php"); self.assertEqual(len(r["cycles"]), 4); self.assertIn("live", r["source"])
            with self.assertRaises(ValueError) as cm: e.product_eol("nope")
            self.assertIn("unknown product", str(cm.exception))
    def test_check_versions(self):
        with mock.patch.object(e._http, "get", fake({"php": (200, PHP), "nodejs": (200, NODE), "nope": (404, b"x")})), mock.patch.object(e, "_today", lambda: TODAY):
            r = e.check_versions([{"product": "php", "version": "7.4.1"}, {"product": "nodejs", "version": "22.1.0"}, {"product": "nope", "version": "1"}])
        self.assertEqual([x["status"] for x in r["results"]], ["EOL", "security-only", "error"])
        with self.assertRaises(ValueError): e.check_versions([])
        with self.assertRaises(ValueError): e.check_versions([{"product": "php"}])
        with self.assertRaises(ValueError): e.check_versions([{"product": "php", "version": "8"}] * 26)
    def test_supported_and_upcoming(self):
        with mock.patch.object(e._http, "get", fake({"php": (200, PHP), "nodejs": (200, NODE)})), mock.patch.object(e, "_today", lambda: TODAY):
            self.assertEqual([x["cycle"] for x in e.supported_php()["supported"]], ["8.4", "8.3", "8.2"])
            r = e.upcoming_eol(["php", "nodejs"], 60)
            self.assertEqual([(x["product"], x["cycle"]) for x in r["upcoming"]], [("php", "8.2")]); self.assertEqual(r["upcoming"][0]["days_left"], 44)
            self.assertEqual(e.upcoming_eol(["php", "nodejs"], 400)["count"], 2)
        for bad in (0, 4000, "x", True):
            with self.assertRaises(ValueError): e.upcoming_eol(["php"], bad)
        with self.assertRaises(ValueError): e.upcoming_eol([])
    def test_php_fallback_when_offline(self):
        def boom(url, **kw): raise OSError("no network")
        with mock.patch.object(e._http, "get", boom):
            r = e.supported_php()
            self.assertIn("may be out of date", r["source"]); self.assertIn("2026-12-15", r["source"]); self.assertTrue(r["supported"])
            with self.assertRaises(ValueError): e.product_eol("nodejs")        # no fallback except php
    def test_snapshot_label(self):
        self.assertIn("may be out of date, check endoflife.date", e.SNAPSHOT_WARNING)
        self.assertTrue(all(set(c) == {"cycle", "eol", "support"} for c in e.PHP_SNAPSHOT))
    def test_bad_product(self):
        for bad in ("", "../etc", "a b", None):
            with self.assertRaises(ValueError): e.product_eol(bad)
    def test_protocol(self):
        out = rpc("eol_checker.py", [{"method": "tools/list"}, call("product_eol", {"product": "../x"}), call("check_versions", {"items": []}), call("upcoming_eol", {"products": ["php"], "days": 0})])
        self.assertEqual({t["name"] for t in out[2]["result"]["tools"]}, {"product_eol", "check_versions", "supported_php", "upcoming_eol"})
        self.assertTrue(all(is_error(out[i]) for i in (3, 4, 5)))
if __name__ == "__main__": unittest.main()
