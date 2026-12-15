import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "servers"))
sys.path.insert(0, os.path.dirname(__file__))
import semver_tools as st
from helpers import rpc, call, data, is_error


class Semver(unittest.TestCase):
    def test_parse(self):
        p = st.parse("v1.2.3-beta.1+build.5")
        self.assertEqual((p["major"], p["minor"], p["patch"]), (1, 2, 3))
        self.assertEqual(p["pre"], ["beta", "1"]); self.assertEqual(p["normalised"], "1.2.3-beta.1+build.5")
        for bad in ["1.2", "01.2.3", "a.b.c", "", "1.2.3-"]:
            with self.assertRaises(ValueError, msg=bad):
                st.parse(bad)

    def test_compare_spec_order(self):
        order = ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0"]
        self.assertEqual(st.sort_versions(list(reversed(order)))["sorted"], order)
        self.assertEqual(st.compare("1.0.0+a", "1.0.0+b")["result"], 0)
        self.assertEqual(st.compare("1.10.0", "1.9.0")["result"], 1)

    def test_bump(self):
        self.assertEqual(st.bump("1.2.3", "major")["to"], "2.0.0")
        self.assertEqual(st.bump("1.2.3", "minor")["to"], "1.3.0")
        self.assertEqual(st.bump("1.2.3", "patch")["to"], "1.2.4")
        self.assertEqual(st.bump("1.2.3-beta.1", "patch")["to"], "1.2.3")
        self.assertEqual(st.bump("2.0.0-rc.1", "major")["to"], "2.0.0")
        self.assertEqual(st.bump("1.2.3", "prerelease", "beta")["to"], "1.2.4-beta.0")
        self.assertEqual(st.bump("1.2.4-beta.0", "prerelease", "beta")["to"], "1.2.4-beta.1")
        self.assertEqual(st.bump("1.2.4-beta.1", "prerelease", "rc")["to"], "1.2.4-rc.0")
        self.assertEqual(st.bump("1.2.3", "premajor")["to"], "2.0.0-0")
        with self.assertRaises(ValueError):
            st.bump("1.2.3", "huge")
        with self.assertRaises(ValueError):
            st.bump("1.2.3", "prerelease", "be ta")

    def test_npm_ranges(self):
        yes = [("1.2.3", "^1.2.3"), ("1.9.9", "^1.2.3"), ("0.2.5", "^0.2.3"), ("0.0.3", "^0.0.3"), ("1.2.9", "~1.2.3"),
               ("1.4.0", "1.x"), ("1.2.7", "1.2.*"), ("5.0.0", "*"), ("2.0.0", ">=1.0.0 <3.0.0"), ("1.5.0", "1.2.3 - 2.3.4"),
               ("2.3.9", "1.2.3 - 2.3"), ("3.1.0", "^1.0.0 || ^3.0.0"), ("1.2.3", "= 1.2.3"), ("1.3.0", ">= 1.2.0")]
        no = [("2.0.0", "^1.2.3"), ("0.3.0", "^0.2.3"), ("0.0.4", "^0.0.3"), ("1.3.0", "~1.2.3"), ("1.2.2", "^1.2.3"),
              ("2.0.0", "1.x"), ("1.2.3-beta.1", "^1.2.0"), ("2.0.0-beta", "^1.2.3"), ("2.4.0", "1.2.3 - 2.3.4"), ("2.0.0", "<2.0.0")]
        for v, r in yes:
            self.assertTrue(st.satisfies(v, r)["satisfies"], (v, r))
        for v, r in no:
            self.assertFalse(st.satisfies(v, r)["satisfies"], (v, r))
        self.assertTrue(st.satisfies("1.2.3-beta.2", "^1.2.3-beta.1")["satisfies"])
        self.assertFalse(st.satisfies("1.2.4-beta.2", "^1.2.3-beta.1")["satisfies"])
        self.assertTrue(st.satisfies("1.2.4-beta.2", "^1.2.0", include_prerelease=True)["satisfies"])
        with self.assertRaises(ValueError):
            st.satisfies("1.2.3", "latest")
        with self.assertRaises(ValueError):
            st.satisfies("1.2.3", ">=")

    def test_pep440(self):
        self.assertEqual(st.parse("1.0RC1", "pep440")["normalised"], "1.0rc1")
        self.assertEqual(st.compare("1.0", "1.0.0", "pep440")["result"], 0)
        order = ["1.0.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.post1", "1.1"]
        self.assertEqual(st.sort_versions(list(reversed(order)), "pep440")["sorted"], order)
        yes = [("1.4.5", "~=1.4.2"), ("1.9", "~=1.4"), ("2.0.3", "==2.0.*"), ("1.5", ">=1.0,<2.0"), ("1.0", "!=1.1")]
        no = [("1.5.0", "~=1.4.2"), ("2.0", "~=1.4"), ("2.1.0", "==2.0.*"), ("2.0", ">=1.0,<2.0"), ("1.1", "!=1.1"),
              ("2.0rc1", ">=1.0"), ("1.0.post1", ">1.0"), ("2.0rc1", "<2.0")]
        for v, r in yes:
            self.assertTrue(st.satisfies(v, r, "pep440")["satisfies"], (v, r))
        for v, r in no:
            self.assertFalse(st.satisfies(v, r, "pep440")["satisfies"], (v, r))
        self.assertTrue(st.satisfies("2.0rc1", ">=2.0rc1", "pep440")["satisfies"])
        for bad in ["~=1", "===1.0", ">=x.y", ">1.0.*"]:
            with self.assertRaises(ValueError, msg=bad):
                st.satisfies("1.0", bad, "pep440")

    def test_max_satisfying_and_invalid(self):
        r = st.max_satisfying(["1.0.0", "1.4.2", "1.9.0", "2.0.0", "junk", "1.10.0-beta.1"], "^1.0.0")
        self.assertEqual(r["max"], "1.9.0"); self.assertEqual(r["invalid"][0]["input"], "junk")
        self.assertIsNone(st.max_satisfying(["3.0.0"], "^1.0.0")["max"])
        self.assertEqual(st.max_satisfying(["1.0", "1.5", "2.0"], "<2", "pep440")["max"], "1.5")
        with self.assertRaises(ValueError):
            st.max_satisfying([], "^1.0.0")
        with self.assertRaises(ValueError):
            st.compare("1.0.0", "2.0.0", "calver")

    def test_protocol(self):
        out = rpc("semver_tools.py", [call("satisfies", {"version": "1.4.0", "range": "^1.2.0"}), call("bump", {"version": "1.2.3", "part": "minor"}),
                                       call("bump", {"version": "nope", "part": "minor"}), call("compare", {"a": "1.0.0"})])
        self.assertTrue(data(out[2])["satisfies"]); self.assertEqual(data(out[3])["to"], "1.3.0")
        self.assertTrue(is_error(out[4])); self.assertTrue(is_error(out[5]))


if __name__ == "__main__":
    unittest.main()
