import os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "servers"))
sys.path.insert(0, os.path.dirname(__file__))
import gitignore_gen as gg
from helpers import rpc, call, data, is_error


def touch(root, rel, content="x", size=None):
    p = os.path.join(root, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.write(b"0" * size if size else content.encode())


class Generate(unittest.TestCase):
    def test_generate_and_dedupe(self):
        r = gg.generate_gitignore(["node", "python", "macos", "secrets/env"])
        t = r["gitignore"]
        self.assertIn("node_modules/", t); self.assertIn("__pycache__/", t); self.assertIn(".DS_Store", t); self.assertIn("!.env.example", t)
        lines = [l for l in t.splitlines() if l and not l.startswith("#")]
        self.assertEqual(len(lines), len(set(lines)))
        r = gg.generate_gitignore("linux, editors")  # comma string; both define *~
        self.assertEqual(r["gitignore"].count("\n*~\n"), 1)
        self.assertTrue(any("secrets-env" in n for n in r["notes"]))

    def test_aliases_and_unknown(self):
        self.assertEqual(gg.generate_gitignore(["Expo", "react-native", "RN"])["stacks"], ["expo-react-native"])
        for bad in [["cobol"], [], "", None]:
            with self.assertRaises(ValueError, msg=str(bad)):
                gg.generate_gitignore(bad)
        names = [x["name"] for x in gg.list_stacks()["stacks"]]
        for want in ["python", "node", "wordpress", "unity", "expo-react-native", "macos", "linux", "windows", "editors", "secrets-env", "build-outputs"]:
            self.assertIn(want, names)


class Matching(unittest.TestCase):
    def ign(self, patterns, path, is_dir=False):
        return gg.is_ignored(path, is_dir, [("", gg.parse_rules(patterns))])[0]

    def test_basic_patterns(self):
        self.assertTrue(self.ign("*.log", "a/b/x.log"))
        self.assertFalse(self.ign("*.log", "a/b/x.txt"))
        self.assertTrue(self.ign("/build", "build", True)); self.assertFalse(self.ign("/build", "src/build", True))
        self.assertTrue(self.ign("build/", "src/build/out.js"))      # parent dir ignored
        self.assertFalse(self.ign("build/", "build", False))         # dir-only pattern vs a file
        self.assertTrue(self.ign("docs/*.md", "docs/a.md")); self.assertFalse(self.ign("docs/*.md", "docs/sub/a.md"))
        self.assertTrue(self.ign("**/cache", "a/b/cache", True)); self.assertTrue(self.ign("a/**/z", "a/b/c/z"))
        self.assertTrue(self.ign("[Ll]ib/", "Lib", True)); self.assertTrue(self.ign("file?.txt", "file1.txt"))
        self.assertTrue(self.ign("abc/**", "abc/x/y"))
        self.assertTrue(self.ign("# c\n\\#hash", "#hash"))

    def test_negation(self):
        pats = ".env\n.env.*\n!.env.example"
        self.assertTrue(self.ign(pats, ".env")); self.assertTrue(self.ign(pats, ".env.local"))
        self.assertFalse(self.ign(pats, ".env.example"))
        # cannot re-include a file whose parent dir is ignored
        self.assertTrue(self.ign("dist/\n!dist/keep.txt", "dist/keep.txt"))
        self.assertFalse(self.ign("*.log\n!keep.log", "keep.log"))


class Risks(unittest.TestCase):
    def build(self, d):
        touch(d, ".env"); touch(d, ".env.example"); touch(d, "keys/server.pem"); touch(d, "node_modules/a/index.js")
        touch(d, "src/app.py"); touch(d, "src/.DS_Store"); touch(d, "assets/big.bin", size=3 * 1024 * 1024)
        touch(d, "__pycache__/x.pyc"); touch(d, ".git/config")

    def test_uncovered_then_covered(self):
        with tempfile.TemporaryDirectory() as d:
            self.build(d)
            os.environ["MCP_ROOT"] = d
            try:
                r = gg.check_ignore_risks(".", large_mb=2)
                paths = {f["path"]: f for f in r["not_covered"]}
                self.assertFalse(r["gitignore_found"])
                for p in [".env", "keys/server.pem", "node_modules/", "src/.DS_Store", "assets/big.bin", "__pycache__/"]:
                    self.assertIn(p, paths)
                self.assertNotIn(".env.example", paths)
                self.assertEqual(r["not_covered"][0]["severity"], "high")
                self.assertFalse(any(p.startswith(".git") for p in paths))
                touch(d, ".gitignore", ".env\n*.pem\nnode_modules/\n.DS_Store\n__pycache__/\n")
                touch(d, "src/.gitignore", "*.bin\n")
                r = gg.check_ignore_risks(".", large_mb=2)
                self.assertTrue(r["gitignore_found"])
                self.assertEqual([f["path"] for f in r["not_covered"]], ["assets/big.bin"])
                self.assertGreaterEqual(r["covered_count"], 5)
                # values are never read: nothing but paths in output
                self.assertNotIn("0000", str(r))
            finally:
                os.environ.pop("MCP_ROOT", None)

    def test_bad_paths(self):
        with tempfile.TemporaryDirectory() as d:
            touch(d, "f.txt")
            os.environ["MCP_ROOT"] = d
            try:
                for bad, kw in [("../", {}), ("f.txt", {}), ("nope", {}), (".", {"large_mb": -1}), (".", {"max_findings": 0})]:
                    with self.assertRaises(ValueError, msg=str(bad) + str(kw)):
                        gg.check_ignore_risks(bad, **kw)
            finally:
                os.environ.pop("MCP_ROOT", None)

    def test_protocol(self):
        with tempfile.TemporaryDirectory() as d:
            touch(d, ".env"); touch(d, "ok.txt")
            out = rpc("gitignore_gen.py", [call("list_stacks"), call("generate_gitignore", {"stacks": ["python"]}), call("generate_gitignore", {"stacks": ["zzz"]}),
                                            call("check_ignore_risks", {"path": "."}), call("check_ignore_risks", {"path": "../x"})], env={"MCP_ROOT": d})
            self.assertGreaterEqual(len(data(out[2])["stacks"]), 11); self.assertIn("__pycache__/", data(out[3])["gitignore"])
            self.assertTrue(is_error(out[4])); self.assertEqual(data(out[5])["not_covered"][0]["path"], ".env"); self.assertTrue(is_error(out[6]))


if __name__ == "__main__":
    unittest.main()
