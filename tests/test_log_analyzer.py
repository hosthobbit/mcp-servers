import os, sys, tempfile, unittest, json
from unittest import mock
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "servers"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import rpc, call, data, is_error, text
import log_analyzer as m

UA_B = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
UA_H = "Mozilla/5.0 (X11; Linux x86_64) Firefox/120.0"
LINES = [
    f'203.0.113.5 - - [10/Dec/2026:10:01:02 +0000] "GET /index.html HTTP/1.1" 200 512 "-" "{UA_H}" 0.012',
    f'203.0.113.5 - - [10/Dec/2026:10:05:02 +0000] "GET /missing?x=1 HTTP/1.1" 404 100 "-" "{UA_H}" 0.003',
    f'198.51.100.7 - - [10/Dec/2026:11:00:00 +0000] "GET /missing HTTP/1.1" 404 100 "-" "{UA_B}" 0.004',
    f'198.51.100.7 - - [10/Dec/2026:11:30:00 +0000] "POST /api HTTP/1.1" 500 20 "-" "{UA_B}" 2.500',
    f'192.0.2.1 - - [10/Dec/2026:11:31:00 +0000] "GET /slow HTTP/1.1" 200 9 "http://x/" "curl/8.0" 1.250',
    'garbage line',
]
COMMON = ['203.0.113.9 - - [10/Dec/2026:10:00:00 +0000] "GET / HTTP/1.0" 200 10', '203.0.113.9 - - [10/Dec/2026:10:00:01 +0000] "GET /x HTTP/1.0" 404 10']
APP = ["2026-12-10T10:00:00Z INFO started", "2026-12-10T10:00:01Z ERROR db failed for 10.1.2.3", "2026-12-10 10:00:02,123 WARNING slow", "2026-12-10T10:00:03Z FATAL boom"]


class Logs(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.d = self.t.name
        for n, ls in (("access.log", LINES), ("common.log", COMMON), ("app.log", APP)):
            with open(os.path.join(self.d, n), "w") as f:
                f.write("\n".join(ls) + "\n")
        self.p = mock.patch.dict(os.environ, {"MCP_ROOT": self.d})
        self.p.start()

    def tearDown(self):
        self.p.stop()
        self.t.cleanup()

    def test_top_ips_and_redact(self):
        r = m.top_ips("access.log", limit=2)
        self.assertEqual(r["stats"]["parsed"], 5)
        self.assertEqual(r["stats"]["unparsed"], 1)
        self.assertEqual(r["top_ips"][0]["count"], 2)
        r = m.top_ips("access.log", redact_ips=True)
        self.assertTrue(all(".x.x" in i["ip"] for i in r["top_ips"]))
        self.assertNotIn("203.0.113.5", json.dumps(r))

    def test_status_and_404(self):
        r = m.status_breakdown("access.log")
        self.assertEqual(r["by_status"], {200: 2, 404: 2, 500: 1})
        self.assertEqual(r["by_class"]["4xx"], 2)
        t = m.top_404_paths("access.log")
        self.assertEqual(t["top_404_paths"][0], {"path": "/missing", "count": 2})

    def test_slow_and_missing_rt(self):
        r = m.slow_requests("access.log", limit=2)
        self.assertEqual([x["seconds"] for x in r["slow_requests"]], [2.5, 1.25])
        self.assertEqual(m.slow_requests("access.log", threshold_seconds=2)["slow_requests"][0]["path"], "/api")
        self.assertEqual(m.slow_requests("common.log")["slow_requests"], [])
        self.assertIn("note", m.slow_requests("common.log"))

    def test_bot_share(self):
        r = m.bot_share("access.log")
        self.assertEqual(r["bot_requests"], 3)
        self.assertEqual(r["bot_share_percent"], 60.0)
        self.assertIn("note", m.bot_share("common.log"))

    def test_hours_and_common_format(self):
        r = m.requests_per_hour("access.log")
        self.assertEqual({b["hour"]: b["requests"] for b in r["histogram"]}, {"2026-12-10 10": 2, "2026-12-10 11": 3})
        self.assertEqual(r["peak"]["hour"], "2026-12-10 11")
        self.assertEqual(m.status_breakdown("common.log")["by_status"], {200: 1, 404: 1})

    def test_error_lines(self):
        r = m.error_lines("app.log")
        self.assertEqual([x["kind"] for x in r["lines"]], ["ERROR", "FATAL"])
        self.assertEqual(r["lines"][0]["line"], 2)
        self.assertEqual(len(m.error_lines("app.log", include_warnings=True)["lines"]), 3)
        red = m.error_lines("app.log", redact_ips=True)["lines"][0]["text"]
        self.assertIn("10.1.x.x", red)
        self.assertIn("HTTP 500", [x["kind"] for x in m.error_lines("access.log")["lines"]])

    def test_max_lines_bound(self):
        r = m.top_ips("access.log", max_lines=2)
        self.assertTrue(r["stats"]["truncated_at_max_lines"])
        self.assertEqual(r["stats"]["lines_read"], 2)

    def test_bad_input(self):
        for fn, a in [(m.top_ips, ("nope.log",)), (m.top_ips, ("../x",)), (m.top_ips, (".",)), (m.status_breakdown, ("access.log", 0)),
                      (m.slow_requests, ("access.log", 5, -1))]:
            with self.assertRaises(ValueError, msg=str(a)):
                fn(*a)
        with self.assertRaises(ValueError):
            m.top_ips("access.log", limit=0)

    def test_protocol(self):
        out = rpc("log_analyzer.py", [call("summary", {"path": "access.log", "redact_ips": True}), call("top_ips", {"path": "/etc/passwd"}), call("top_ips", {})], env={"MCP_ROOT": self.d})
        r = data(out[2])
        self.assertEqual(r["stats"]["parsed"], 5)
        self.assertNotIn("203.0.113", json.dumps(r))
        self.assertTrue(is_error(out[3]))
        self.assertTrue(is_error(out[4]))


if __name__ == "__main__":
    unittest.main()
