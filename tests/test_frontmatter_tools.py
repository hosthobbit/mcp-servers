import os, sys, unittest
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "servers"))
sys.path.insert(0, HERE)
import frontmatter_tools as F
from helpers import rpc, call, data, text, is_error

YAML = """---
title: "Hello: world"
draft: false
count: 3
ratio: 1.5
empty:
tags: [a, "b, c", 'd']
authors:
  - Ann
  - Bo  # comment
meta:
  lang: en
  level: 2
summary: >
  folded line one
  line two
# a comment
note: 'it''s'
---
Body here
"""

TOML = '+++\ntitle = "T"\ntags = ["x", "y"]\nwhen = 2026-01-02\n\n[extra]\nk = 1\n+++\nBody\n'


class Front(unittest.TestCase):
    def test_parse_yaml_subset(self):
        r = F.parse_frontmatter(text=YAML)
        d = r["data"]
        self.assertEqual(r["format"], "yaml")
        self.assertEqual(d["title"], "Hello: world")
        self.assertIs(d["draft"], False)
        self.assertEqual((d["count"], d["ratio"], d["empty"]), (3, 1.5, None))
        self.assertEqual(d["tags"], ["a", "b, c", "d"])
        self.assertEqual(d["authors"], ["Ann", "Bo"])
        self.assertEqual(d["meta"], {"lang": "en", "level": 2})
        self.assertEqual(d["summary"], "folded line one line two\n")
        self.assertEqual(d["note"], "it's")
        self.assertEqual(r["body_starts_at_line"], 20)

    def test_parse_toml(self):
        r = F.parse_frontmatter(text=TOML)
        self.assertEqual(r["format"], "toml")
        self.assertEqual(r["data"]["extra"], {"k": 1})
        self.assertEqual(r["data"]["when"], "2026-01-02")

    def test_unsupported_yaml_is_loud(self):
        for bad in ("a: &x 1\n", "a:\n  b:\n    c: 1\n", "a:\n  - k: v\n", "a: [1, 2\n", "a: 1\na: 2\n"):
            with self.assertRaises(ValueError, msg=bad):
                F.parse_frontmatter(text=f"---\n{bad}---\nx")
        with self.assertRaises(ValueError):
            F.parse_frontmatter(text="---\na: 1\nno closing")

    def test_none_and_strip(self):
        self.assertEqual(F.parse_frontmatter(text="# Just text")["format"], "none")
        self.assertEqual(F.strip_frontmatter(text=YAML), "Body here\n")
        self.assertEqual(F.strip_frontmatter(text=TOML), "Body\n")
        self.assertEqual(F.strip_frontmatter(text="plain"), "plain")

    def test_list_keys_and_validate(self):
        ks = {k["key"]: k["type"] for k in F.list_keys(text=YAML)["keys"]}
        self.assertEqual(ks["tags"], "list")
        self.assertEqual(ks["empty"], "null")
        r = F.validate_required(keys=["title", "empty", "nope", "meta.lang", "meta.zzz"], text=YAML)
        self.assertEqual((r["missing"], r["empty"], r["ok"]), (["nope", "meta.zzz"], ["empty"], False))
        self.assertTrue(F.validate_required(keys=["title"], text=YAML)["ok"])
        self.assertFalse(F.validate_required(keys=["title"], text="no fm")["ok"])
        with self.assertRaises(ValueError):
            F.validate_required(keys=[], text=YAML)

    def test_set_key_replace_block_list_keeps_rest(self):
        out = F.set_key(key="authors", value=["Cy", "Di"], text=YAML)
        self.assertIn("authors: [Cy, Di]", out)
        self.assertNotIn("- Ann", out)
        self.assertIn("meta:\n  lang: en", out)
        self.assertIn("# a comment", out)
        self.assertTrue(out.endswith("Body here\n"))
        self.assertEqual(F.parse_frontmatter(text=out)["data"]["meta"]["level"], 2)

    def test_set_key_add_and_quote_and_create(self):
        out = F.set_key(key="version", value="1.0", text=YAML)
        self.assertIn('version: "1.0"', out)  # would otherwise read back as a number
        self.assertIn("title: ", F.set_key(key="title", value="Next: one", text="---\ntitle: old\n---\nB"))
        new = F.set_key(key="draft", value=True, text="Just a body\n")
        self.assertEqual(new, "---\ndraft: true\n---\n\nJust a body\n")
        self.assertEqual(F.set_key(key="n", value=None, text="---\na: 1\n---\n").splitlines()[2], "n: null")

    def test_set_key_toml_and_crlf(self):
        out = F.set_key(key="draft", value=False, text=TOML)
        self.assertLess(out.index("draft = false"), out.index("[extra]"))
        self.assertEqual(F.parse_frontmatter(text=out)["data"]["draft"], False)
        self.assertIn('title = "New"', F.set_key(key="title", value="New", text=TOML))
        crlf = "---\r\na: 1\r\n---\r\nBody\r\n"
        self.assertEqual(F.set_key(key="a", value=2, text=crlf), "---\r\na: 2\r\n---\r\nBody\r\n")

    def test_set_key_bad_input(self):
        for kw in ({"key": "bad key", "value": 1, "text": "x"}, {"key": "a.b", "value": 1, "text": "x"},
                   {"key": "a", "value": {"x": {"y": 1}}, "text": "x"}, {"key": "a", "value": None, "text": TOML},
                   {"key": "a", "value": 1, "text": "---\nb:\n  c:\n    d: 1\n---\n"}):
            with self.assertRaises(ValueError, msg=kw):
                F.set_key(**kw)

    def test_protocol(self):
        out = rpc("frontmatter_tools.py", [call("parse_frontmatter", {"text": YAML}), call("set_key", {"text": "---\na: 1\n---\nB", "key": "b", "value": [1, 2]}),
                                           call("set_key", {"text": "x", "key": "bad key", "value": 1})])
        self.assertEqual(data(out[2])["data"]["count"], 3)
        self.assertIn("b: [1, 2]", text(out[3]))
        self.assertTrue(is_error(out[4]))


if __name__ == "__main__":
    unittest.main()
