import base64, hashlib, json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "servers"))
sys.path.insert(0, os.path.dirname(__file__))
import secret_scan as ss
from helpers import rpc, call, data, text, is_error

H = hashlib.sha256(b"obviously-fake-test-material").hexdigest()          # 64 hex chars, generated at runtime
B64 = base64.b64encode(hashlib.sha256(b"fake-two").digest()).decode().rstrip("=")[:32]
FAKES = {
    "aws-access-key-id": "AK" + "IA" + H[:16].upper(),
    "github-token": "gh" + "p_" + H[:36],
    "slack-token": "xo" + "xb-" + "1234567890-" + H[:24],
    "stripe-key": "s" + "k_live_" + H[:24],
    "jwt": base64.urlsafe_b64encode(b'{"alg":"none"}').decode().rstrip("=") + "." + base64.urlsafe_b64encode(b'{"sub":"fake-user"}').decode().rstrip("=") + "." + H[:20],
    "private-key-block": "-----BEGIN " + "RSA PRIVATE KEY-----",
}


def write(root, rel, content, mode="w"):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, mode) as f:
        f.write(content)


class Scan(unittest.TestCase):
    def test_each_rule_detected_and_redacted(self):
        for rule, val in FAKES.items():
            r = ss.scan_text(f"line one\nvalue = {val}\n")
            rules = [f["rule"] for f in r["findings"]]
            self.assertIn(rule, rules, rule)
            f = r["findings"][0]
            self.assertEqual(f["line"], 2); self.assertTrue(f["preview"].startswith(val[:4])); self.assertIn(f"len {len(val)}", f["preview"])
            self.assertNotIn(val, json.dumps(r))
            if rule != "private-key-block":
                self.assertNotIn(val[:12], json.dumps(r))

    def test_generic_assignment(self):
        r = ss.scan_text(f'api_key = "{B64}"\nDB_PASSWORD: {H[:32]}\n')
        self.assertEqual([f["rule"] for f in r["findings"]], ["generic-high-entropy-assignment"] * 2)
        self.assertEqual(r["findings"][0]["key_name"], "api_key")
        self.assertNotIn(B64, json.dumps(r))

    def test_false_positives_avoided(self):
        clean = ('password = "changeme-please-change-me"\napi_key = os.environ["API_KEY_VALUE_XYZ"]\ntoken = "${TOKEN_FROM_CI_SYSTEM_1}"\n'
                 'secret_name = "my_secret_database_name_here"\nAUTH_URL = "https://example.com/auth/login/path1234"\n'
                 'token = "short"\nauthToken = getAuthenticationTokenFromStoreNow()\n# just words about a secret token and password\n')
        self.assertEqual(ss.scan_text(clean)["findings"], [])

    def test_baseline_and_inline_markers(self):
        t = f"a = {FAKES['github-token']}\nb = {FAKES['stripe-key']}  # secret-scan:ignore\n"
        r = ss.scan_text(t)
        self.assertEqual(r["count"], 1)
        fid = r["findings"][0]["id"]
        self.assertEqual(ss.scan_text(t, ignore=[fid])["count"], 0)
        self.assertEqual(ss.scan_text(t, ignore=["rule:github-token"])["suppressed_by_baseline"], 1)
        self.assertEqual(ss.scan_text(t, ignore=["rule:nothing"])["count"], 1)

    def test_scan_path_skips_and_bounds(self):
        with tempfile.TemporaryDirectory() as d:
            os.environ["MCP_ROOT"] = d
            try:
                write(d, "src/config.py", f'TOKEN = "{FAKES["github-token"]}"\n')
                write(d, "node_modules/pkg/x.js", f'k = "{FAKES["github-token"]}"\n')
                write(d, "blob.dat", b"\0\0" + FAKES["github-token"].encode(), "wb")
                write(d, "data.txt", "\0binary" + FAKES["stripe-key"], "w")
                write(d, "tests/fixture.txt", f"{FAKES['aws-access-key-id']}\n")
                r = ss.scan_path(".")
                self.assertEqual({f["file"] for f in r["findings"]}, {"src/config.py", "tests/fixture.txt"})
                self.assertGreaterEqual(r["skipped"]["binary"], 1)
                r = ss.scan_path(".", ignore=["tests/*"])
                self.assertEqual([f["file"] for f in r["findings"]], ["src/config.py"])
                self.assertEqual(ss.scan_path("src/config.py")["count"], 1)
                self.assertTrue(ss.scan_path(".", max_findings=1)["truncated"])
                for i in range(5):
                    write(d, f"many/f{i}.txt", "plain text\n")
                self.assertTrue(ss.scan_path("many", max_files=2)["truncated"])
                self.assertNotIn(FAKES["github-token"], json.dumps(ss.scan_path(".")))
            finally:
                os.environ.pop("MCP_ROOT", None)

    def test_bad_input(self):
        with tempfile.TemporaryDirectory() as d:
            os.environ["MCP_ROOT"] = d
            try:
                for fn, kw in [(ss.scan_path, {"path": "../etc"}), (ss.scan_path, {"path": "missing"}), (ss.scan_path, {"max_files": 0}),
                               (ss.scan_path, {"max_findings": 999}), (ss.scan_text, {"text": 5}), (ss.scan_text, {"text": "x", "ignore": "all"}),
                               (ss.scan_text, {"text": "x" * (ss.MAX_TEXT_CHARS + 1)})]:
                    with self.assertRaises(ValueError, msg=str(kw)[:40]):
                        fn(**kw)
            finally:
                os.environ.pop("MCP_ROOT", None)

    def test_protocol(self):
        with tempfile.TemporaryDirectory() as d:
            write(d, "app.env", f"STRIPE={FAKES['stripe-key']}\n")
            out = rpc("secret_scan.py", [call("scan_path", {"path": "."}), call("scan_text", {"text": f"x = {FAKES['jwt']}"}), call("scan_path", {"path": "../x"}), call("scan_text", {})],
                      env={"MCP_ROOT": d})
            self.assertEqual(data(out[2])["findings"][0]["rule"], "stripe-key"); self.assertNotIn(FAKES["stripe-key"], text(out[2]))
            self.assertEqual(data(out[3])["findings"][0]["rule"], "jwt"); self.assertTrue(is_error(out[4])); self.assertTrue(is_error(out[5]))


if __name__ == "__main__":
    unittest.main()
