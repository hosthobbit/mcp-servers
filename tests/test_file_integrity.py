import hashlib, json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "servers"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import file_integrity as F
from helpers import rpc, call, data, text, is_error


def w(d, rel, content=b"x"):
    p = os.path.join(d, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "wb") as f:
        f.write(content)
    return p


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = os.path.realpath(self.tmp.name)
        self._old = os.environ.get("MCP_ROOT")
        os.environ["MCP_ROOT"] = self.d
        w(self.d, "proj/a.txt", b"alpha"); w(self.d, "proj/sub/b.py", b"print(1)"); w(self.d, "proj/.git/ignored", b"zzz")

    def tearDown(self):
        if self._old is None: os.environ.pop("MCP_ROOT", None)
        else: os.environ["MCP_ROOT"] = self._old
        self.tmp.cleanup()


class Manifest(Base):
    def test_manifest_content_and_no_write(self):
        before = sorted(os.listdir(os.path.join(self.d, "proj")))
        m = json.loads(F.make_manifest("proj"))
        self.assertEqual(sorted(m["files"]), ["a.txt", "sub/b.py"])
        self.assertEqual(m["files"]["a.txt"]["sha256"], hashlib.sha256(b"alpha").hexdigest())
        self.assertEqual(sorted(os.listdir(os.path.join(self.d, "proj"))), before)

    def test_verify_clean_then_added_removed_changed(self):
        man = F.make_manifest("proj")
        self.assertTrue(F.verify_manifest("proj", man)["ok"])
        w(self.d, "proj/a.txt", b"ALPHA"); os.remove(os.path.join(self.d, "proj/sub/b.py")); w(self.d, "proj/new.txt", b"n")
        r = F.verify_manifest("proj", man)
        self.assertFalse(r["ok"])
        self.assertEqual((r["changed"], r["removed"], r["added"]), (["a.txt"], ["sub/b.py"], ["new.txt"]))

    def test_bad_manifest_and_paths(self):
        for bad in ("not json", "[]", '{"files": 5}', '{"files": {"a": 1}}'):
            with self.assertRaises(ValueError): F.verify_manifest("proj", bad)
        with self.assertRaises(ValueError): F.make_manifest("../outside")
        with self.assertRaises(ValueError): F.make_manifest("nope")

    def test_file_limits_reported_as_skipped(self):
        old = F.MAX_FILE_BYTES
        F.MAX_FILE_BYTES = 6
        try:
            m = json.loads(F.make_manifest("proj"))
        finally:
            F.MAX_FILE_BYTES = old
        self.assertIn("a.txt", m["files"]); self.assertIn("sub/b.py", m["skipped"])

    def test_manifest_output_bounded_and_valid_json(self):
        for i in range(400): w(self.d, f"big/{'n' * 60}{i}.txt", b"x")
        txt = F.make_manifest("big")
        self.assertLess(len(txt), 50000)
        self.assertTrue(json.loads(txt)["truncated"])


class Compare(Base):
    def test_compare(self):
        w(self.d, "x1", b"abcdef"); w(self.d, "x2", b"abcdef"); w(self.d, "x3", b"abcXef")
        self.assertTrue(F.compare_files("x1", "x2")["identical"])
        r = F.compare_files("x1", "x3")
        self.assertFalse(r["identical"]); self.assertEqual(r["first_difference_offset"], 3)

    def test_compare_bad(self):
        with self.assertRaises(ValueError): F.compare_files("proj", "proj/a.txt")
        with self.assertRaises(ValueError): F.compare_files("../etc/passwd", "proj/a.txt")


class Summary(Base):
    def test_tree_hash_changes_on_edit_and_rename(self):
        a = F.hash_tree_summary("proj")
        self.assertEqual(a["files"], 2); self.assertEqual(a["total_bytes"], 13)
        self.assertEqual(F.hash_tree_summary("proj")["tree_sha256"], a["tree_sha256"])
        os.rename(os.path.join(self.d, "proj/a.txt"), os.path.join(self.d, "proj/c.txt"))
        self.assertNotEqual(F.hash_tree_summary("proj")["tree_sha256"], a["tree_sha256"])


class Protocol(Base):
    def test_end_to_end(self):
        env = {"MCP_ROOT": self.d}
        man = text(rpc("file_integrity.py", [call("make_manifest", {"path": "proj"})], env)[2])
        out = rpc("file_integrity.py", [call("verify_manifest", {"path": "proj", "manifest_json": man}), call("hash_tree_summary", {"path": "proj"}),
                                        call("compare_files", {"a": "proj/a.txt", "b": "../x"})], env)
        self.assertTrue(data(out[2])["ok"]); self.assertEqual(data(out[3])["files"], 2); self.assertTrue(is_error(out[4]))


if __name__ == "__main__":
    unittest.main()
