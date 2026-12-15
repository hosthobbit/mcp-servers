import os, sys, tempfile, unittest, json
from unittest import mock
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "servers"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import rpc, call, data, is_error, text

import todo_finder as m


def mk(d, rel, content):
    p = os.path.join(d, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        f.write(content)


class Todo(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.d = self.t.name
        mk(self.d, "src/a.py", "x = 1\n# TODO: fix this\n# FIXME(bob) broken\nprint('ok')\n")
        mk(self.d, "src/b.js", "// HACK - temp\n/* NOTE: keep */\nlet todo = 1; // not a TODO tag? TODO later\n")
        mk(self.d, "node_modules/z.js", "// TODO vendor\n")
        mk(self.d, "README.md", "Nothing here, just words like todo and Note.\n")
        self.p = mock.patch.dict(os.environ, {"MCP_ROOT": self.d})
        self.p.start()

    def tearDown(self):
        self.p.stop()
        self.t.cleanup()

    def test_finds_with_lines(self):
        r = m.find()
        got = {(i["file"], i["line"], i["tag"]) for i in r["items"]}
        self.assertIn((os.path.join("src", "a.py"), 2, "TODO"), got)
        self.assertIn((os.path.join("src", "a.py"), 3, "FIXME"), got)
        texts = [i["text"] for i in r["items"] if i["tag"] == "FIXME"]
        self.assertEqual(texts, ["broken"])

    def test_vendor_skipped_and_counts(self):
        r = m.find()
        self.assertFalse(any("node_modules" in i["file"] for i in r["items"]))
        self.assertEqual(r["counts"]["HACK"], 1)
        self.assertEqual(r["counts"]["NOTE"], 1)

    def test_tag_filter(self):
        r = m.find(tags=["fixme"])
        self.assertEqual(r["total"], 1)
        self.assertEqual(list(r["counts"]), ["FIXME"])

    def test_glob_filter(self):
        r = m.find(glob="*.js")
        self.assertTrue(all(i["file"].endswith(".js") for i in r["items"]))
        self.assertGreater(r["total"], 0)

    def test_cap(self):
        r = m.find(limit=1)
        self.assertEqual(len(r["items"]), 1)
        self.assertTrue(r["results_capped"])
        self.assertGreater(r["total"], 1)

    def test_bad_input(self):
        with self.assertRaises(ValueError):
            m.find(tags=["BUG"])
        with self.assertRaises(ValueError):
            m.find(limit=0)
        with self.assertRaises(ValueError):
            m.find(path="../")
        with self.assertRaises(ValueError):
            m.find_todos(tags="TODO")

    def test_protocol(self):
        out = rpc("todo_finder.py", [call("find_todos", {"tags": ["TODO"]}), call("find_todos", {"tags": ["NOPE"]})], env={"MCP_ROOT": self.d})
        self.assertGreaterEqual(data(out[2])["total"], 1)
        self.assertTrue(is_error(out[3]))


if __name__ == "__main__":
    unittest.main()
