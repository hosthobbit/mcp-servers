import os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "servers"))
import _sandbox as sb, _http, mcpkit

class Sandbox(unittest.TestCase):
    def test_confines(self):
        with tempfile.TemporaryDirectory() as d:
            os.environ["MCP_ROOT"] = d
            open(os.path.join(d, "a.txt"), "w").write("hi")
            self.assertEqual(sb.read_text("a.txt"), "hi")
            for bad in ("../x", "/etc/passwd", "sub/../../x"):
                with self.assertRaises(ValueError): sb.safe_path(bad)
            os.symlink("/etc", os.path.join(d, "link"))
            with self.assertRaises(ValueError): sb.safe_path("link/passwd")
            self.assertEqual([r for r, _ in sb.walk(".")], ["a.txt"])
    def tearDown(self): os.environ.pop("MCP_ROOT", None)

class Http(unittest.TestCase):
    def test_blocks_private_and_non_http(self):
        for u in ("http://127.0.0.1/", "http://localhost:8000/", "file:///etc/passwd", "ftp://x/", "http://169.254.169.254/"):
            with self.assertRaises(ValueError, msg=u): _http.check_url(u)
    def test_allow_private_flag(self):
        os.environ["MCP_ALLOW_PRIVATE"] = "1"
        try: _http.check_url("http://127.0.0.1/")
        finally: os.environ.pop("MCP_ALLOW_PRIVATE")

class Kit(unittest.TestCase):
    def test_truncates_big_output(self):
        s = mcpkit.Server("x")
        @s.tool("big", "big")
        def big(): return "a" * (mcpkit.MAX_OUTPUT + 10)
        out = s.call("big", {})["content"][0]["text"]
        self.assertIn("truncated", out); self.assertLess(len(out), mcpkit.MAX_OUTPUT + 100)
if __name__ == "__main__": unittest.main()
