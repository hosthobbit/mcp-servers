import os, sys, tempfile, unittest
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "servers"))
sys.path.insert(0, HERE)
import markdown_toc as m
from helpers import rpc, call, data, text, is_error

DOC = """# Title

## Intro
text
```
# not a heading
## nor this
```
## Intro
### Sub *em* and `code`
#### Deep
## Intro
Setext one
==========
"""


class Toc(unittest.TestCase):
    def test_headings_ignore_fences_and_setext(self):
        hs = m.parse_headings(DOC)
        self.assertEqual([h["title"] for h in hs], ["Title", "Intro", "Intro", "Sub em and code", "Deep", "Intro", "Setext one"])
        self.assertEqual(hs[1]["line"], 3)

    def test_duplicate_slugs(self):
        slugs = [h["slug"] for h in m.parse_headings(DOC)]
        self.assertEqual(slugs[1:3], ["intro", "intro-1"])
        self.assertEqual(slugs[5], "intro-2")
        self.assertEqual(slugs[3], "sub-em-and-code")

    def test_slug_punctuation(self):
        self.assertEqual(m.slugify("Hello, World! v1.2 (beta) snake_case"), "hello-world-v12-beta-snake_case")
        self.assertEqual(m.parse_headings("# A & B\n")[0]["slug"], "a--b")

    def test_generate_toc_levels(self):
        toc = m.generate_toc(text=DOC, min_level=2, max_level=3)
        self.assertEqual(toc.splitlines()[0], "- [Intro](#intro)")
        self.assertIn("  - [Sub em and code](#sub-em-and-code)", toc)
        self.assertNotIn("Deep", toc)

    def test_update_toc_replaces_and_is_idempotent(self):
        src = "# T\n\n<!-- TOC -->\nold junk\n<!-- /TOC -->\n\n## A\n## B\n"
        new = m.update_toc(text=src)
        self.assertIn("- [A](#a)\n- [B](#b)", new)
        self.assertNotIn("old junk", new)
        self.assertEqual(m.update_toc(text=new), new)

    def test_update_toc_bad_markers(self):
        with self.assertRaises(ValueError):
            m.update_toc(text="## A\n")
        with self.assertRaises(ValueError):
            m.update_toc(text="<!-- /TOC -->\n<!-- TOC -->\n")

    def test_heading_order(self):
        r = m.check_heading_order(text="## Start\n#### Jump\n# One\n# Two\n")
        kinds = {i["issue"] for i in r["issues"]}
        self.assertEqual(kinds, {"first heading is not H1", "skipped level", "multiple H1"})
        self.assertTrue(m.check_heading_order(text="# A\n## B\n### C\n")["ok"])

    def test_bad_input(self):
        for kw in ({}, {"text": "x", "path": "y"}):
            with self.assertRaises(ValueError):
                m.headings(**kw)
        with self.assertRaises(ValueError):
            m.generate_toc(text="# a", min_level=4, max_level=2)
        with self.assertRaises(ValueError):
            m.generate_toc(text="# a", min_level=0)

    def test_path_sandboxed(self):
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "a.md"), "w").write("# Hi\n## There\n")
            old = os.environ.get("MCP_ROOT")
            os.environ["MCP_ROOT"] = d
            try:
                self.assertEqual(m.headings(path="a.md")["count"], 2)
                with self.assertRaises(ValueError):
                    m.headings(path="../etc/passwd")
            finally:
                if old is None:
                    del os.environ["MCP_ROOT"]
                else:
                    os.environ["MCP_ROOT"] = old

    def test_protocol(self):
        out = rpc("markdown_toc.py", [call("generate_toc", {"text": "# T\n## A\n"}), call("headings", {}), {"method": "tools/list"}])
        self.assertEqual(text(out[2]), "- [A](#a)")
        self.assertTrue(is_error(out[3]))
        self.assertEqual(len(out[4]["result"]["tools"]), 4)


if __name__ == "__main__":
    unittest.main()
