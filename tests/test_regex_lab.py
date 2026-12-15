import os, sys, time, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "servers"))
sys.path.insert(0, os.path.dirname(__file__))
import regex_lab as R
from helpers import rpc, call, data, text, is_error


class RegexLab(unittest.TestCase):
    def test_matches_groups_spans(self):
        r = R.test(r"(?P<k>\w+)=(\d+)", "a=1, bb=22")
        self.assertEqual(r["total_matches"], 2)
        m = r["matches"][1]
        self.assertEqual((m["start"], m["end"], m["text"]), (5, 10, "bb=22"))
        self.assertEqual(m["groups"], ["bb", "22"]); self.assertEqual(m["named"], {"k": "bb"})
        self.assertEqual(m["group_spans"], [[5, 7], [8, 10]])

    def test_flags_and_modes(self):
        self.assertEqual(R.test("abc", "ABC", flags="i", mode="fullmatch")["total_matches"], 1)
        self.assertEqual(R.test("abc", "xabc", mode="match")["total_matches"], 0)
        self.assertEqual(R.test("^b", "a\nb", flags="m")["total_matches"], 1)
        with self.assertRaises(ValueError):
            R.test("a", "a", flags="z")
        with self.assertRaises(ValueError):
            R.test("a", "a", mode="nope")

    def test_replace_and_split(self):
        r = R.replace_preview(r"(\w+)@(\w+)", "joe@site, ann@web", r"\2:\1")
        self.assertEqual(r["result"], "site:joe, web:ann"); self.assertEqual(r["replacements"], 2)
        self.assertEqual(R.replace_preview("a", "aaa", "b", count=2)["result"], "bba")
        with self.assertRaisesRegex(ValueError, "replacement"):
            R.replace_preview("a", "a", r"\9")
        self.assertEqual(R.split_preview(r"\s*,\s*", "a , b,c")["shown"], ["a", "b", "c"])

    def test_invalid_pattern_and_caps(self):
        with self.assertRaisesRegex(ValueError, "invalid pattern"):
            R.test("(unclosed", "x")
        with self.assertRaises(ValueError):
            R.test("a" * 3000, "x")
        with self.assertRaises(ValueError):
            R.test("a", "x" * 200000)
        with self.assertRaises(ValueError):
            R.test("", "x")
        with self.assertRaises(ValueError):
            R.test("a", "a", timeout=99)

    def test_catastrophic_backtracking_killed(self):
        t0 = time.time()
        with self.assertRaisesRegex(ValueError, "catastrophic"):
            R.test(r"^(a+)+$", "a" * 60 + "b", timeout=1.0)
        self.assertLess(time.time() - t0, 5)

    def test_match_output_capped(self):
        r = R.test("a", "a" * 5000)
        self.assertEqual(r["matches_shown"], 100); self.assertEqual(r["total_matches"], 5000)

    def test_explain(self):
        e = R.explain_tool(r"^(\d{3})-[a-z]+$")
        toks = [x["token"] for x in e["steps"]]
        self.assertIn(r"\d", toks); self.assertIn("{3}", toks); self.assertEqual(e["capturing_groups"], 1)
        self.assertTrue(R.explain_tool("(a+)+b")["warnings"])
        self.assertFalse(R.explain_tool("(ab)+")["warnings"])
        with self.assertRaises(ValueError):
            R.explain_tool("[a-")

    def test_escape(self):
        import re
        s = "a.b*c(d)"
        self.assertTrue(re.fullmatch(R.escape(s), s))

    def test_protocol(self):
        out = rpc("regex_lab.py", [{"method": "tools/list"}, call("test", {"pattern": r"\d+", "text": "a12b3"}),
                                   call("test", {"pattern": r"^(a+)+$", "text": "a" * 50 + "b", "timeout": 0.5}),
                                   call("explain", {"pattern": "a|b"}), call("escape", {"text": "1+1"})])
        self.assertEqual(len(out[2]["result"]["tools"]), 5)
        self.assertEqual(data(out[3])["total_matches"], 2)
        self.assertTrue(is_error(out[4])); self.assertIn("catastrophic", text(out[4]))
        self.assertEqual(len(data(out[5])["steps"]), 3)
        self.assertEqual(text(out[6]), "1\\+1")


if __name__ == "__main__":
    unittest.main()
