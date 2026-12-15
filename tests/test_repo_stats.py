import os, sys, tempfile, unittest, json
from unittest import mock
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "servers"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import rpc, call, data, is_error, text

import repo_stats as m


def mk(d, rel, content, mode="w"):
    p = os.path.join(d, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, mode) as f:
        f.write(content)


class RepoStats(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.d = self.t.name
        mk(self.d, "a.py", "# c\nx = 1\n\n'''doc'''\n")
        mk(self.d, "b.js", "/* block\nmore */\nlet y;\n// line\nlet z;\n")
        mk(self.d, "node_modules/x.js", "var a;\n")
        mk(self.d, "bin.py", b"\0\1\2", "wb")
        mk(self.d, "notes.unknownext", "hi\n")
        self.p = mock.patch.dict(os.environ, {"MCP_ROOT": self.d})
        self.p.start()

    def tearDown(self):
        self.p.stop()
        self.t.cleanup()

    def test_language_count_at_least_30(self):
        self.assertGreaterEqual(len({v[0] for v in m.LANGS.values()}), 30)

    def test_summary_counts(self):
        r = m.summary()
        langs = {x["language"]: x for x in r["languages"]}
        self.assertEqual(langs["Python"]["code"], 2)
        self.assertEqual(langs["Python"]["comment"], 1)
        self.assertEqual(langs["JavaScript"]["comment"], 3)
        self.assertEqual(langs["JavaScript"]["code"], 2)
        self.assertEqual(r["files_counted"], 2)

    def test_skips(self):
        r = m.summary()
        self.assertEqual(r["skipped"]["binary"], 1)
        self.assertEqual(r["skipped"]["vendor_dirs"], 1)
        self.assertEqual(r["skipped"]["unknown_ext"], 1)

    def test_largest_and_ext(self):
        r = m.largest_files(limit=1)
        self.assertEqual(len(r["files"]), 1)
        self.assertEqual(r["files"][0]["path"], "b.js")
        exts = {e["ext"] for e in m.by_extension()["extensions"]}
        self.assertEqual(exts, {".py", ".js"})

    def test_bad_input(self):
        with self.assertRaises(ValueError):
            m.summary("../..")
        with self.assertRaises(ValueError):
            m.summary("a.py")
        with self.assertRaises(ValueError):
            m.largest_files(limit=0)
        with self.assertRaises(ValueError):
            m.largest_files(limit="x")

    def test_symlink_out_not_followed(self):
        with tempfile.TemporaryDirectory() as out:
            mk(out, "evil.py", "x=1\n" * 50)
            os.symlink(out, os.path.join(self.d, "link"))
            r = m.summary()
            self.assertEqual(r["files_counted"], 2)
            with self.assertRaises(ValueError):
                m.summary("link")

    def test_protocol(self):
        out = rpc("repo_stats.py", [call("summary"), call("largest_files", {"limit": 1}), call("summary", {"path": "/etc"})], env={"MCP_ROOT": self.d})
        self.assertEqual(data(out[2])["files_counted"], 2)
        self.assertEqual(len(data(out[3])["files"]), 1)
        self.assertTrue(is_error(out[4]))


if __name__ == "__main__":
    unittest.main()
