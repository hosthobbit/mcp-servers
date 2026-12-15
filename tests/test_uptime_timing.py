import http.server, os, sys, threading, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "servers"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import uptime_timing as U
from helpers import rpc, call, data, is_error


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/redir":
            self.send_response(302); self.send_header("Location", "/ok"); self.send_header("Content-Length", "0"); self.end_headers(); return
        body = b"hello world" * 10
        self.send_response(200 if self.path != "/missing" else 404)
        self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

    def log_message(self, *a):
        pass


class Local(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown(); cls.srv.server_close()

    def setUp(self):
        self._old = os.environ.get("MCP_ALLOW_PRIVATE")
        os.environ["MCP_ALLOW_PRIVATE"] = "1"

    def tearDown(self):
        if self._old is None:
            os.environ.pop("MCP_ALLOW_PRIVATE", None)
        else:
            os.environ["MCP_ALLOW_PRIVATE"] = self._old

    def test_time_request(self):
        r = U.time_request(self.url + "/ok")
        self.assertEqual((r["status"], r["bytes_read"]), (200, 110))
        self.assertIsNone(r["tls_handshake_ms"])
        for k in ("dns_ms", "tcp_connect_ms", "time_to_first_byte_ms", "total_ms"):
            self.assertGreaterEqual(r[k], 0)
        self.assertIn("this machine", r["note"])
        self.assertEqual(U.time_request(self.url + "/missing")["status"], 404)

    def test_redirect_not_followed(self):
        r = U.time_request(self.url + "/redir")
        self.assertEqual(r["status"], 302); self.assertEqual(r["redirect_location_not_followed"], "/ok")

    def test_sample_stats(self):
        r = U.sample(self.url + "/ok", count=2)
        self.assertEqual((r["succeeded"], r["failed"]), (2, 0))
        self.assertLessEqual(r["total_ms"]["min"], r["total_ms"]["max"])
        self.assertEqual(U.stats([1, 2, 3, 4, 5, 6, 7, 8, 9, 10])["p90"], 9)
        self.assertEqual(U.stats([5.0, 1.0, 3.0])["median"], 3.0)
        self.assertIsNone(U.stats([]))

    def test_sample_limits(self):
        for kw in ({"count": 0}, {"count": 11}, {"count": 1.5}, {"count": True}, {"interval_seconds": 0.5}):
            with self.assertRaises(ValueError, msg=str(kw)):
                U.sample(self.url, **kw)

    def test_port_check(self):
        self.assertEqual(U.port_check("127.0.0.1", self.port)["state"], "open")
        import socket
        t = socket.socket(); t.bind(("127.0.0.1", 0)); free = t.getsockname()[1]; t.close()
        self.assertEqual(U.port_check("127.0.0.1", free)["state"], "closed")
        for bad in (0, 65536, -1, "80", None, True):
            with self.assertRaises(ValueError, msg=str(bad)):
                U.port_check("127.0.0.1", bad)
        for bad in ("http://127.0.0.1", "127.0.0.1:80", "a/b", "", "user@host"):
            with self.assertRaises(ValueError, msg=bad):
                U.port_check(bad, 80)

    def test_compare(self):
        r = U.compare_urls([self.url + "/a", self.url + "/b", "http://127.0.0.1:1/"])
        self.assertEqual(len(r["results"]), 3)
        self.assertEqual(len(r["fastest_to_slowest"]), 2)
        self.assertIn("error", r["results"][2])
        for bad in ([], [self.url], [self.url] * 6, "x", [self.url, "ftp://example.com/"]):
            with self.assertRaises(ValueError, msg=str(bad)):
                U.compare_urls(bad)


class Blocked(unittest.TestCase):
    def setUp(self):
        self._old = os.environ.pop("MCP_ALLOW_PRIVATE", None)

    def tearDown(self):
        if self._old is not None:
            os.environ["MCP_ALLOW_PRIVATE"] = self._old

    def test_private_and_scheme_blocked(self):
        for u in ("http://127.0.0.1:9/", "http://localhost/", "file:///etc/passwd", "ftp://example.com/", "http://user:pw@example.com/", "nonsense", ""):
            with self.assertRaises(ValueError, msg=u):
                U.time_request(u)
        with self.assertRaises(ValueError):
            U.port_check("127.0.0.1", 80)
        with self.assertRaises(ValueError):
            U.sample("http://127.0.0.1:9/", count=1)


class Protocol(unittest.TestCase):
    def test_protocol(self):
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            url = f"http://127.0.0.1:{srv.server_address[1]}/ok"
            env = {"MCP_ALLOW_PRIVATE": "1"}
            out = rpc("uptime_timing.py", [call("time_request", {"url": url}), call("time_request", {"url": "ftp://x"}), {"method": "tools/list"}], env=env)
            self.assertEqual(data(out[2])["status"], 200)
            self.assertTrue(is_error(out[3]))
            self.assertEqual({t["name"] for t in out[4]["result"]["tools"]}, {"time_request", "sample", "port_check", "compare_urls"})
            blocked = rpc("uptime_timing.py", [call("time_request", {"url": url})], env={"MCP_ALLOW_PRIVATE": "0"})
            self.assertTrue(is_error(blocked[2]))
        finally:
            srv.shutdown(); srv.server_close()


if __name__ == "__main__":
    unittest.main()
