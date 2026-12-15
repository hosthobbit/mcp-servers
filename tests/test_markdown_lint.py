import os, sys, tempfile, unittest
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "servers"))
sys.path.insert(0, HERE)
import markdown_lint as L
from helpers import rpc, call, data, is_error


def rules(findings):
    return [(f["rule"], f["line"]) for f in findings]


class Lint(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.TemporaryDirectory()
        self.old = os.environ.get("MCP_ROOT")
        os.environ["MCP_ROOT"] = self.d.name
        os.makedirs(os.path.join(self.d.name, "docs"))
        with open(os.path.join(self.d.name, "docs", "guide.md"), "w") as f:
            f.write("# Guide\n## Setup\n")
        with open(os.path.join(self.d.name, "README.md"), "w") as f:
            f.write("# R\n[ok](docs/guide.md#setup) [bad](docs/missing.md) [anchor](docs/guide.md#nope)\n")

    def tearDown(self):
        self.d.cleanup()
        if self.old is None:
            os.environ.pop("MCP_ROOT", None)
        else:
            os.environ["MCP_ROOT"] = self.old

    def test_links_and_anchors(self):
        r = L.lint(text="# T\n[a](docs/guide.md#setup)\n[b](docs/nope.md)\n[c](docs/guide.md#zzz)\n[d](#t)\n[e](#missing)\n[f](https://example.com)\n")
        got = rules(r["findings"])
        self.assertEqual(got, [("broken-link", 3), ("broken-link", 4), ("broken-link", 6)])

    def test_path_relative_resolution_and_escape(self):
        with open(os.path.join(self.d.name, "docs", "x.md"), "w") as f:
            f.write("# X\n[up](../README.md) [sib](guide.md) [esc](../../outside.md)\n")
        r = L.lint(path="docs/x.md")
        self.assertEqual([f["line"] for f in r["findings"] if f["rule"] == "broken-link"], [2])
        self.assertIn("outside", r["findings"][0]["message"])

    def test_structure_rules(self):
        t = "# A\n### B\n## A\ntrailing   \n```\nunclosed [x]()\n"
        r = rules(L.lint(text=t, check_links=False)["findings"])
        self.assertIn(("heading-skip", 2), r)
        self.assertIn(("trailing-space", 4), r)
        self.assertIn(("unclosed-fence", 5), r)
        self.assertNotIn(("empty-link", 6), r)  # inside the fence

    def test_duplicate_heading_and_hard_break(self):
        r = rules(L.lint(text="# A\n## Same\ntext  \nmore\n## Same\n")["findings"])
        self.assertIn(("duplicate-heading", 5), r)
        self.assertNotIn(("trailing-space", 3), r)

    def test_empty_links_alt_bare_todo(self):
        t = "[](x.md) [text]() ![](pic.png) see https://example.com/a and <https://ok.example> TODO fix\n`https://code.example TODO`\n"
        r = rules(L.lint(text=t, check_links=False)["findings"])
        self.assertIn(("empty-link", 1), r)
        self.assertIn(("image-no-alt", 1), r)
        self.assertEqual([x for x in r if x[0] == "bare-url"], [("bare-url", 1)])
        self.assertEqual([x for x in r if x[0] == "todo"], [("todo", 1)])

    def test_undefined_reference(self):
        r = rules(L.lint(text="# T\n[a][x] and [b][y]\n\n[x]: docs/guide.md\n")["findings"])
        self.assertEqual(r, [("undefined-reference", 2)])

    def test_folder_check_bounded(self):
        r = L.check_links_in_folder(".")
        self.assertEqual(r["files_checked"], 2)
        self.assertEqual({p["file"] for p in r["problems"]}, {"README.md"})
        self.assertEqual(len(r["problems"]), 2)
        self.assertTrue(L.check_links_in_folder(".", max_files=1)["more_files_not_checked"])

    def test_bad_input(self):
        for fn, kw in ((L.lint, {}), (L.lint, {"text": "a", "path": "b"}), (L.check_links_in_folder, {"max_files": 0}),
                       (L.check_links_in_folder, {"folder": "README.md"}), (L.check_links_in_folder, {"folder": "../.."})):
            with self.assertRaises(ValueError):
                fn(**kw)

    def test_protocol(self):
        out = rpc("markdown_lint.py", [call("lint", {"text": "# T\n[a](nofile.md)\n"}), call("lint", {})], env={"MCP_ROOT": self.d.name})
        self.assertEqual(data(out[2])["counts"]["error"], 1)
        self.assertTrue(is_error(out[3]))


if __name__ == "__main__":
    unittest.main()
