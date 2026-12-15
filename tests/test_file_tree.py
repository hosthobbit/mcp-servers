import os, sys, tempfile, unittest, json
from unittest import mock
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "servers"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import rpc, call, data, is_error, text

import time
import file_tree as m


def mk(d, rel, content="x"):
    p = os.path.join(d, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w") as f:
        f.write(content)


class Tree(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.d = self.t.name
        mk(self.d, "a/b/c/deep.txt", "d" * 10)
        mk(self.d, "a/one.py", "1" * 2048)
        mk(self.d, "top.py", "t")
        mk(self.d, "node_modules/junk.js", "j" * 5000)
        mk(self.d, "big/f.bin", "b" * 100000)
        old = os.path.join(self.d, "a", "one.py")
        os.utime(old, (time.time() - 10 * 86400,) * 2)
        self.p = mock.patch.dict(os.environ, {"MCP_ROOT": self.d})
        self.p.start()

    def tearDown(self):
        self.p.stop()
        self.t.cleanup()

    def test_tree_depth_and_ignore(self):
        out = m.tree(depth=1)
        self.assertIn("a/", out)
        self.assertIn("[depth limit]", out)
        self.assertNotIn("deep.txt", out)
        self.assertNotIn("node_modules", out)
        self.assertIn("top.py  (1 B)", out)
        self.assertIn("deep.txt", m.tree(depth=5))
        self.assertIn("node_modules", m.tree(ignore=[]))

    def test_tree_cap(self):
        out = m.tree(max_entries=2)
        self.assertIn("output cut at 2", out)

    def test_find(self):
        r = m.find("*.py")
        self.assertEqual({x["path"] for x in r["results"]}, {"top.py", os.path.join("a", "one.py")})
        self.assertEqual(m.find("*.js")["matches"], 0)
        self.assertEqual(m.find("*.py", limit=1)["results_capped"], True)

    def test_recent(self):
        r = m.recently_changed(n=2)
        self.assertEqual(len(r["files"]), 2)
        r = m.recently_changed(since="2d")
        self.assertNotIn(os.path.join("a", "one.py"), [f["path"] for f in r["files"]])
        r = m.recently_changed(since="2020-01-01")
        self.assertEqual(r["matched"], 4)

    def test_du(self):
        r = m.disk_usage_by_dir()
        self.assertEqual(r["folders"][0]["name"], "big/")
        names = {f["name"] for f in r["folders"]}
        self.assertNotIn("node_modules/", names)

    def test_bad_input(self):
        for fn, a in [(m.tree, {"depth": -1}), (m.tree, {"path": "top.py"}), (m.tree, {"path": "../.."}), (m.find, {"pattern": ""}),
                      (m.recently_changed, {"since": "banana"}), (m.recently_changed, {"n": 0}), (m.disk_usage_by_dir, {"ignore": "x"})]:
            with self.assertRaises(ValueError, msg=str(a)):
                fn(**a)

    def test_symlinks_not_followed(self):
        with tempfile.TemporaryDirectory() as out:
            mk(out, "secret.txt", "s")
            os.symlink(out, os.path.join(self.d, "lnk"))
            self.assertIn("symlink, not followed", m.tree())
            self.assertEqual(m.find("secret.txt")["matches"], 0)
            with self.assertRaises(ValueError):
                m.tree("lnk")

    def test_protocol(self):
        out = rpc("file_tree.py", [call("tree", {"depth": 2}), call("find", {"pattern": "*.py"}), call("disk_usage_by_dir"), call("tree", {"path": "/etc"})], env={"MCP_ROOT": self.d})
        self.assertIn("top.py", text(out[2]))
        self.assertEqual(data(out[3])["matches"], 2)
        self.assertGreater(data(out[4])["total_bytes"], 100000)
        self.assertTrue(is_error(out[5]))


if __name__ == "__main__":
    unittest.main()
