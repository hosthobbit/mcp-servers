import os, sys, tempfile, unittest, json
from unittest import mock
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "servers"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from helpers import rpc, call, data, is_error, text

import duplicate_files as m


def mk(d, rel, content):
    p = os.path.join(d, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.write(content)


class Dups(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.TemporaryDirectory()
        self.d = self.t.name
        mk(self.d, "a.bin", b"A" * 2000)
        mk(self.d, "sub/a_copy.bin", b"A" * 2000)
        mk(self.d, "sub/a_copy2.bin", b"A" * 2000)
        mk(self.d, "same_size.bin", b"B" * 2000)
        mk(self.d, "tiny1.txt", b"x")
        mk(self.d, "tiny2.txt", b"x")
        mk(self.d, "node_modules/a.bin", b"A" * 2000)
        self.p = mock.patch.dict(os.environ, {"MCP_ROOT": self.d})
        self.p.start()

    def tearDown(self):
        self.p.stop()
        self.t.cleanup()

    def test_groups_and_waste(self):
        r = m.find_dups()
        self.assertEqual(r["duplicate_sets"], 1)
        st = r["sets"][0]
        self.assertEqual(st["copies"], 3)
        self.assertEqual(st["wasted_bytes"], 4000)
        self.assertEqual(r["total_wasted_bytes"], 4000)
        self.assertIn("cannot delete", r["note"])

    def test_same_size_different_content_not_dup(self):
        r = m.find_dups()
        files = [f for s in r["sets"] for f in s["files"]]
        self.assertNotIn("same_size.bin", files)

    def test_min_size(self):
        r = m.find_dups(min_size=0)
        self.assertEqual(r["duplicate_sets"], 2)
        self.assertEqual(m.find_dups(min_size=5000)["duplicate_sets"], 0)

    def test_nothing_deleted_and_hardlink_not_wasted(self):
        os.link(os.path.join(self.d, "a.bin"), os.path.join(self.d, "hard.bin"))
        before = sorted(os.listdir(self.d))
        r = m.find_dups()
        self.assertEqual(r["sets"][0]["copies"], 3)
        self.assertEqual(sorted(os.listdir(self.d)), before)
        self.assertTrue(os.path.exists(os.path.join(self.d, "sub", "a_copy.bin")))

    def test_symlink_and_escape(self):
        with tempfile.TemporaryDirectory() as out:
            mk(out, "x.bin", b"A" * 2000)
            os.symlink(out, os.path.join(self.d, "lnk"))
            self.assertEqual(m.find_dups()["sets"][0]["copies"], 3)
            with self.assertRaises(ValueError):
                m.find_dups("lnk")

    def test_bad_input_and_cap(self):
        with self.assertRaises(ValueError):
            m.find_dups(min_size=-1)
        with self.assertRaises(ValueError):
            m.find_dups(max_sets="a")
        with self.assertRaises(ValueError):
            m.find_dups("a.bin")
        mk(self.d, "c1.dat", b"C" * 3000)
        mk(self.d, "c2.dat", b"C" * 3000)
        self.assertEqual(len(m.find_dups(max_sets=1)["sets"]), 1)

    def test_no_delete_tool_exposed(self):
        out = rpc("duplicate_files.py", [{"method": "tools/list"}, call("find_duplicates", {"min_size": 1000}), call("find_duplicates", {"path": ".."})], env={"MCP_ROOT": self.d})
        names = [t["name"] for t in out[2]["result"]["tools"]]
        self.assertEqual(names, ["find_duplicates"])
        self.assertEqual(data(out[3])["duplicate_sets"], 1)
        self.assertTrue(is_error(out[4]))


if __name__ == "__main__":
    unittest.main()
