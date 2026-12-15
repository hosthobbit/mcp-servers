import http.server, json, os, sys, threading, unittest
from unittest import mock
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "servers")); sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import rpc, call, data, is_error
import wp_exposure_check as w

USERS = json.dumps([{"id": 1, "name": "Site Admin", "slug": "admin"}, {"id": 2, "name": "Ed", "slug": "editor"}])
SOFT404 = "<html><body>Page not found</body></html>"
DBLEAK = "<?php define('DB_NAME','x'); define('DB_PASSWORD','TOPSECRETPW');" + "x" * 500
LOG = "[01-Dec-2026 10:00:00 UTC] PHP Warning: something in /var/www/secret/path.php" + "y" * 500
HEAD = "ref: refs/heads/main\n"
LISTING = "<html><head><title>Index of /wp-content/uploads</title></head>" + "z" * 500


def site(routes, default=(404, SOFT404)):
    def get(url, **kw):
        path = "/" + url.split("/", 3)[3]
        st, body = routes.get(path, routes.get(path.split("?")[0], default))
        return st, {}, body.encode()
    return get


class T(unittest.TestCase):
    def test_base_url(self):
        self.assertEqual(w.base_url("example.com/blog?x=1"), "https://example.com")
        self.assertEqual(w.base_url("http://example.com:8080/a"), "http://example.com:8080")
        for bad in ("", "ftp://example.com", "https://user:pw@example.com", None, "file:///etc/passwd"):
            with self.assertRaises(ValueError): w.base_url(bad)

    def test_users_exposed_and_restricted(self):
        with mock.patch.object(w._http, "get", site({"/wp-json/wp/v2/users": (200, USERS)})):
            r = w.check_rest_users("https://example.com")
        self.assertTrue(r["exposed"]); self.assertEqual([u["slug"] for u in r["users"]], ["admin", "editor"])
        with mock.patch.object(w._http, "get", site({"/wp-json/wp/v2/users": (401, "{}")})):
            self.assertFalse(w.check_rest_users("https://example.com")["exposed"])
        with mock.patch.object(w._http, "get", site({})):
            r = w.check_rest_users("https://example.com")
        self.assertFalse(r["exposed"]); self.assertEqual(len(r["tried"]), 2)

    def test_users_fallback_route(self):
        with mock.patch.object(w._http, "get", site({"/": (200, USERS)}, default=(404, ""))):
            self.assertTrue(w.check_rest_users("example.com")["exposed"])

    def test_xmlrpc_get_only(self):
        calls = []
        def get(url, **kw):
            calls.append((url, kw.get("method", "GET")))
            return 405, {}, b"XML-RPC server accepts POST requests only."
        with mock.patch.object(w._http, "get", get):
            r = w.check_xmlrpc("https://example.com")
        self.assertTrue(r["responds"]); self.assertEqual(calls, [("https://example.com/xmlrpc.php", "GET")])
        with mock.patch.object(w._http, "get", site({"/xmlrpc.php": (200, SOFT404)})):
            self.assertFalse(w.check_xmlrpc("https://example.com")["responds"])

    def test_exposed_files_signatures_and_soft404(self):
        routes = {"/wp-config.php.bak": (200, DBLEAK), "/wp-content/debug.log": (200, LOG), "/.git/HEAD": (200, HEAD),
                  "/wp-content/uploads/": (200, LISTING), "/readme.html": (200, SOFT404), "/license.txt": (404, "")}
        with mock.patch.object(w._http, "get", site(routes)):
            r = w.check_exposed_files("https://example.com")
        by = {f["path"]: f for f in r["files"]}
        self.assertTrue(by["/wp-config.php.bak"]["looks_real"]); self.assertEqual(by["/wp-config.php.bak"]["severity"], "critical")
        self.assertTrue(by["/wp-content/debug.log"]["looks_real"]); self.assertTrue(by["/wp-content/uploads/"]["looks_real"])
        self.assertFalse(by["/readme.html"]["looks_real"]); self.assertIn("soft-404", by["/readme.html"]["message"])
        self.assertEqual(by["/license.txt"]["status"], 404); self.assertEqual(by["/.git/HEAD"]["snippet"], "ref: refs/heads/main")
        blob = json.dumps(r)
        self.assertNotIn("TOPSECRETPW", blob); self.assertNotIn("/var/www/secret", blob)
        self.assertEqual(r["exposed_count"], 4)
        for f in r["files"]:
            self.assertLessEqual(len(f.get("snippet", "")), 200)

    def test_summary_priority_and_errors(self):
        routes = {"/wp-json/wp/v2/users": (200, USERS), "/xmlrpc.php": (405, "XML-RPC server accepts POST requests only."),
                  "/wp-config.php.bak": (200, DBLEAK), "/readme.html": (200, "<html>WordPress readme</html>")}
        with mock.patch.object(w._http, "get", site(routes)):
            r = w.summary("https://example.com")
        sev = [p["severity"] for p in r["prioritised"]]
        self.assertEqual(sev[0], "critical"); self.assertEqual(sev, sorted(sev, key=w.SEV_ORDER.get)); self.assertEqual(r["finding_count"], 4)
        def blocked(url, **kw): raise ValueError("example.com resolves to a non-public address")
        with mock.patch.object(w._http, "get", blocked):
            with self.assertRaises(ValueError): w.summary("https://example.com")

    def test_unreachable_is_not_a_finding(self):
        def down(url, **kw): raise OSError("timed out")
        with mock.patch.object(w._http, "get", down):
            r = w.check_exposed_files("https://example.com")
        self.assertEqual(r["exposed_count"], 0); self.assertTrue(all(f["looks_real"] is None for f in r["files"]))

    def test_permission_wording(self):
        self.assertIn("permission", w.__doc__.lower())
        for t in w.s.tools.values(): self.assertIn("permission", t["spec"]["description"])

    def test_protocol_against_local_server(self):
        class H(http.server.BaseHTTPRequestHandler):
            seen = []
            def do_GET(self):
                H.seen.append(self.path)
                body, st = {"/xmlrpc.php": (b"XML-RPC server accepts POST requests only.", 405), "/.git/HEAD": (HEAD.encode(), 200)}.get(self.path, (b"nope", 404))
                self.send_response(st); self.end_headers(); self.wfile.write(body)
            def do_POST(self): H.seen.append("POST"); self.send_response(500); self.end_headers()
            def log_message(self, *a): pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            addr = f"http://127.0.0.1:{srv.server_address[1]}"
            out = rpc("wp_exposure_check.py", [call("check_xmlrpc", {"site": addr}), call("check_exposed_files", {"site": addr}), call("check_xmlrpc", {"site": "ftp://x"}),
                                              call("check_xmlrpc", {"site": addr})], env={"MCP_ALLOW_PRIVATE": "1"}, timeout=60)
            self.assertTrue(data(out[2])["responds"]); self.assertTrue(is_error(out[4]))
            self.assertTrue({f["path"]: f for f in data(out[3])["files"]}["/.git/HEAD"]["looks_real"])
            self.assertNotIn("POST", H.seen)
            # blocked by default: loopback is non-public
            blocked = rpc("wp_exposure_check.py", [call("check_xmlrpc", {"site": addr})], env={"MCP_ALLOW_PRIVATE": ""})
            self.assertTrue(is_error(blocked[2]))
        finally:
            srv.shutdown()
if __name__ == "__main__": unittest.main()
