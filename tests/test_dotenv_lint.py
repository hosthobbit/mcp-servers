import hashlib, json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "servers"))
sys.path.insert(0, os.path.dirname(__file__))
import dotenv_lint as dl
from helpers import rpc, call, data, text, is_error

FAKE = hashlib.sha256(b"fake-env-material").hexdigest()[:32]       # runtime-generated, obviously fake
FAKE_GH = "gh" + "p_" + hashlib.sha256(b"x").hexdigest()[:36]


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = self.tmp.name
        os.environ["MCP_ROOT"] = self.d

    def tearDown(self):
        os.environ.pop("MCP_ROOT", None)
        self.tmp.cleanup()

    def w(self, rel, content):
        p = os.path.join(self.d, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", newline="") as f:
            f.write(content)

    def rules(self, path, **kw):
        return {(i["rule"], i.get("key")) for i in dl.lint(path, **kw)["issues"]}


class Lint(Base):
    def test_syntax_and_quotes(self):
        self.w(".env", 'GOOD=1\nnot a line\nBAD KEY=2\n9START=3\nOPEN="never closed\nNEXT=ok\n')
        r = dl.lint(".env")
        rules = {(i["rule"], i["line"]) for i in r["issues"]}
        self.assertIn(("syntax", 2), rules); self.assertIn(("key-name", 3), rules); self.assertIn(("key-name", 4), rules)
        self.assertIn(("unterminated-quote", 5), rules)
        self.w(".env2", 'MULTI="line one\nline two"\nAFTER=1\n')
        self.assertEqual(dl.lint(".env2")["counts"]["error"], 0); self.assertEqual(dl.lint(".env2")["keys"], 2)

    def test_style_rules(self):
        self.w(".env", "A = 1\nB=has space\nC=a;b\nA=2\nD=\nE=\"\"\nF=url://h/p?x=1&y=2\nG=$HOME/x\nH=ok # comment\nexport I=1\nMY-KEY=1\n")
        got = self.rules(".env")
        for want in [("spaces-around-equals", "A"), ("unquoted-space", "B"), ("unquoted-special", "C"), ("duplicate-key", "A"), ("empty-value", "D"),
                     ("empty-value", "E"), ("unquoted-special", "G"), ("key-name", "MY-KEY")]:
            self.assertIn(want, got)
        self.assertNotIn(("unquoted-special", "F"), got); self.assertNotIn(("unquoted-space", "H"), got)
        self.assertIn(("export-prefix", None), got)

    def test_crlf_bom(self):
        self.w(".env", "﻿A=1\r\nB=2\r\n")
        got = {i["rule"] for i in dl.lint(".env")["issues"]}
        self.assertIn("bom", got); self.assertIn("crlf-line-endings", got)

    def test_secret_in_example_key_names_only(self):
        self.w(".env.example", f"API_TOKEN={FAKE}\nGH={FAKE_GH}\nDB_PASSWORD=changeme\nPORT=3000\nSTRIPE_SECRET=your-key-here\nEMPTY=\n")
        r = dl.lint(".env.example")
        sec = [i for i in r["issues"] if i["rule"] == "likely-secret-in-example"]
        self.assertEqual({i["key"] for i in sec}, {"API_TOKEN", "GH"})
        self.assertNotIn(FAKE, json.dumps(r)); self.assertNotIn(FAKE_GH, json.dumps(r)); self.assertNotIn(FAKE[:6], json.dumps(r))
        self.assertTrue(r["treated_as_example"]); self.assertNotIn("empty-value", {i["rule"] for i in r["issues"]})
        # the same content in a real .env is not reported as an example secret
        self.w(".env", f"API_TOKEN={FAKE}\n")
        self.assertNotIn("likely-secret-in-example", {i["rule"] for i in dl.lint(".env")["issues"]})

    def test_bad_input(self):
        for p in ["../x", "missing.env", "."]:
            with self.assertRaises(ValueError, msg=p):
                dl.lint(p)


class Compare(Base):
    def test_compare_keys_only(self):
        self.w(".env.example", "A=1\nB=\nC=x\nD=\n")
        self.w(".env", f"A={FAKE}\nC=\nD=\nZ=extra\n")
        r = dl.compare_env(".env.example", ".env")
        self.assertEqual(r["missing_in_env"], ["B"]); self.assertEqual(r["extra_in_env"], ["Z"])
        self.assertEqual(r["empty_in_env"], ["C", "D"]); self.assertEqual(r["empty_but_example_has_default"], ["C"])
        self.assertFalse(r["in_sync"]); self.assertNotIn(FAKE, json.dumps(r))
        self.w(".env", "A=1\nB=2\nC=3\nD=4\n")
        self.assertTrue(dl.compare_env(".env.example", ".env")["in_sync"])
        with self.assertRaises(ValueError):
            dl.compare_env(".env.example", "nope")


class Gitignore(Base):
    def test_check_gitignore(self):
        self.w(".env", "A=1\n"); self.w("app/.env.local", "A=1\n"); self.w(".env.example", "A=\n")
        r = dl.check_gitignore(".")
        self.assertFalse(r["gitignore_found"]); self.assertFalse(r["ok"]); self.assertIn(".env", r["not_ignored"]); self.assertIn("app/.env.local", r["not_ignored"])
        self.assertTrue(r["suggested_lines"])
        self.w(".gitignore", ".env\n.env.*\n!.env.example\n")
        r = dl.check_gitignore(".")
        self.assertTrue(r["ok"], r["not_ignored"]); self.assertEqual(r["example_files_ignored"], [])
        self.w(".gitignore", ".env*\n")
        r = dl.check_gitignore(".")
        self.assertTrue(r["example_files_ignored"])
        self.w(".gitignore", "/.env\n")
        r = dl.check_gitignore(".")
        self.assertIn("app/.env.local", r["not_ignored"]); self.assertNotIn(".env", r["not_ignored"])
        with self.assertRaises(ValueError):
            dl.check_gitignore("../up")

    def test_protocol(self):
        self.w(".env.example", f"SECRET_KEY={FAKE}\n"); self.w(".env", "A=1\n")
        out = rpc("dotenv_lint.py", [call("lint", {"path": ".env.example"}), call("compare_env", {"example_path": ".env.example", "env_path": ".env"}),
                                      call("check_gitignore", {"root": "."}), call("lint", {"path": "nope"}), call("lint", {})], env={"MCP_ROOT": self.d})
        self.assertEqual(data(out[2])["issues"][0]["key"], "SECRET_KEY"); self.assertNotIn(FAKE, text(out[2]))
        self.assertEqual(data(out[3])["missing_in_env"], ["SECRET_KEY"]); self.assertFalse(data(out[4])["ok"])
        self.assertTrue(is_error(out[5])); self.assertTrue(is_error(out[6]))


if __name__ == "__main__":
    unittest.main()
