import os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "servers"))
sys.path.insert(0, os.path.dirname(__file__))
import text_diff as T
from helpers import rpc, call, data, is_error

A = "one\ntwo\nthree\nfour\nfive\nsix\nseven\neight\nnine\nten\n"
B = "one\ntwo\nTHREE\nfour\nfive\nsix\nseven\neight\nnine\nten\neleven\n"


class TextDiff(unittest.TestCase):
    def test_unified(self):
        r = T.unified_diff(A, B)
        self.assertFalse(r["identical"]); self.assertIn("-three", r["diff"]); self.assertIn("+THREE", r["diff"])
        self.assertTrue(T.unified_diff("x\n", "x\n")["identical"])
        with self.assertRaises(ValueError):
            T.unified_diff(A, B, context=99)

    def test_word_diff(self):
        r = T.word_diff("the quick brown fox", "the slow brown fox jumps")
        self.assertIn("[-quick-]{+slow+}", r["marked_up"])
        self.assertEqual((r["words_added"], r["words_removed"]), (2, 1))

    def test_similarity(self):
        self.assertEqual(T.similarity_ratio("abc", "abc")["ratio"], 1.0)
        self.assertEqual(T.similarity_ratio("", "")["ratio"], 1.0)
        self.assertEqual(T.similarity_ratio("a b c d", "a b x d", mode="words")["ratio"], 0.75)
        with self.assertRaises(ValueError):
            T.similarity_ratio("a", "b", mode="bogus")
        with self.assertRaises(ValueError):
            T.similarity_ratio("a" * 30000, "b", mode="chars")

    def test_apply_roundtrip(self):
        d = T.unified_diff(A, B)["diff"]
        self.assertEqual(T.apply_patch(d, A)["result"], B)
        d0 = T.unified_diff(A, B, context=0)["diff"]
        self.assertEqual(T.apply_patch(d0, A)["result"], B)
        d_del = T.unified_diff(A, "", context=1)["diff"]
        self.assertEqual(T.apply_patch(d_del, A)["result"], "")
        d_new = T.unified_diff("", B)["diff"]
        self.assertEqual(T.apply_patch(d_new, "")["result"], B)

    def test_apply_refuses_mismatch(self):
        d = T.unified_diff(A, B)["diff"]
        with self.assertRaisesRegex(ValueError, "does not match"):
            T.apply_patch(d, A.replace("three", "3"))
        with self.assertRaises(ValueError):  # shifted by one line: strict, no fuzz
            T.apply_patch(d, "extra\n" + A)

    def test_apply_bad_patch(self):
        for bad in ("", "not a patch", "@@ -1,2 +1,1 @@\n a\n", "--- a\n+++ b\n"):
            with self.assertRaises(ValueError):
                T.apply_patch(bad, "a\nb\n")
        two = "--- a\n+++ a\n@@ -1 +1 @@\n-a\n+b\n--- c\n+++ c\n@@ -1 +1 @@\n-x\n+y\n"
        with self.assertRaisesRegex(ValueError, "more than one file"):
            T.apply_patch(two, "a\n")

    def test_crlf_and_no_trailing_newline(self):
        a, b = "x\r\ny\r\n", "x\r\nz\r\n"
        self.assertEqual(T.apply_patch(T.unified_diff(a, b)["diff"], a)["result"], b)
        a, b = "x\ny", "x\nz"
        self.assertEqual(T.apply_patch(T.unified_diff(a, b)["diff"], a)["result"], "x\nz")

    def test_compare_files(self):
        with tempfile.TemporaryDirectory() as d:
            for n, c in (("a.txt", A), ("b.txt", B)):
                with open(os.path.join(d, n), "w") as f:
                    f.write(c)
            os.environ["MCP_ROOT"] = d
            try:
                r = T.compare_files("a.txt", "b.txt")
                self.assertFalse(r["identical"]); self.assertEqual(r["b_lines"], 11)
                with self.assertRaises(ValueError):
                    T.compare_files("a.txt", "../b.txt")
            finally:
                del os.environ["MCP_ROOT"]

    def test_missing_args(self):
        with self.assertRaises(ValueError):
            T.unified_diff("x")

    def test_protocol(self):
        d = T.unified_diff(A, B)["diff"]
        out = rpc("text_diff.py", [{"method": "tools/list"}, call("apply_patch", {"text": A, "patch": d}),
                                   call("apply_patch", {"text": "zzz\n", "patch": d})])
        self.assertEqual(len(out[2]["result"]["tools"]), 5)
        self.assertEqual(data(out[3])["result"], B)
        self.assertTrue(is_error(out[4]))


if __name__ == "__main__":
    unittest.main()
