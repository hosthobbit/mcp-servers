import os, sys, tempfile, unittest
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "servers"))
sys.path.insert(0, HERE)
import html_to_markdown as H
from helpers import rpc, call, data, text, is_error

PAGE = """<html><head><title>My Page</title><style>p{color:red}</style><script>var x = "<p>nope</p>";</script></head><body>
<nav><a href="/">Home</a></nav>
<article><h1>Hello <em>big</em> world</h1>
<p>Some <strong>bold</strong> and <a href="/a b" title="T">link</a>, plus <code>x = `1`</code> &amp; snake_case.<br>Next line</p>
<ul><li>One<ul><li>Nested A</li><li>Nested B</li></ul></li><li>Two<li>Three (unclosed li)</ul>
<ol start="3"><li>Third</li></ol>
<blockquote><p>Quote</p><p>Second</p></blockquote>
<pre><code class="language-python">def f():
    return 1
</code></pre>
<table><tr><th>A</th><th>B | pipe</th></tr><tr><td>1</td><td>2</td></tr></table>
<img src="pic.png" alt="A pic"><p>1. not a list</p>
</article>
<div class="cookie-banner">Accept cookies</div><footer>Footer text</footer></body></html>"""


class Html(unittest.TestCase):
    def setUp(self):
        self.md = H.html_to_markdown(html=PAGE, base_url="https://example.com/dir/")

    def test_inline_and_headings(self):
        self.assertIn("# Hello *big* world", self.md)
        self.assertIn("**bold**", self.md)
        self.assertIn('[link](https://example.com/a%20b "T")', self.md)
        self.assertIn("`` x = `1` ``", self.md)
        self.assertIn("& snake_case.  \nNext line", self.md)

    def test_lists_nested_and_implied_close(self):
        self.assertIn("- One\n  - Nested A\n  - Nested B\n- Two\n- Three (unclosed li)", self.md)
        self.assertIn("3. Third", self.md)

    def test_block_things(self):
        self.assertIn("> Quote\n>\n> Second", self.md)
        self.assertIn("```python\ndef f():\n    return 1\n```", self.md)
        self.assertIn("![A pic](https://example.com/dir/pic.png)", self.md)
        self.assertIn("1\\. not a list", self.md)

    def test_table_pipe_escape(self):
        self.assertIn("| A   | B \\| pipe |", self.md)
        self.assertIn("| --- |", self.md)

    def test_noise_and_scripts_removed(self):
        for junk in ("Home", "Accept cookies", "Footer text", "nope", "color:red"):
            self.assertNotIn(junk, self.md)
        kept = H.html_to_markdown(html=PAGE, strip_noise=False)
        self.assertIn("Footer text", kept)
        self.assertNotIn("nope", kept)

    def test_unsafe_links_and_images(self):
        md = H.html_to_markdown(html='<p><a href="javascript:alert(1)">click</a> <img src="data:image/png;base64,AAA" alt="inline"> <a href="https://x.example/">https://x.example/</a></p>')
        self.assertEqual(md.strip(), "click inline <https://x.example/>")
        self.assertNotIn("![", H.html_to_markdown(html='<img src="a.png" alt="A">', include_images=False))

    def test_malformed_and_empty(self):
        self.assertEqual(H.html_to_markdown(html="<p>one<p>two</b></i><div>three"), "one\n\ntwo\n\nthree\n")
        self.assertEqual(H.html_to_markdown(html=""), "")
        self.assertEqual(H.html_to_markdown(html="a < b & c"), "a < b & c\n")

    def test_strip_tags(self):
        t = H.strip_tags(html="<p>A &amp; B</p><script>x()</script><ul><li>one</li><li>two</li></ul><style>.a{}</style>done")
        self.assertEqual(t, "A & B\n\n- one\n- two\n\ndone")
        self.assertIn("Footer text", H.strip_tags(html=PAGE))
        self.assertNotIn("Footer text", H.strip_tags(html=PAGE, drop_noise=True))

    def test_extract_main_text(self):
        filler = "This is a long sentence about gardens, soil, and patient watering of plants. " * 4
        page = f"""<html><head><title>Garden Notes</title></head><body><div class="sidebar"><p>{filler}</p></div>
        <div id="wrap"><div class="post"><p>{filler}</p><p>{filler}</p></div><div class="links"><a href="/a">a link</a> <a href="/b">another</a> <a href="/c">third</a></div></div></body></html>"""
        r = H.extract_main_text(html=page)
        self.assertEqual((r["title"], r["method"]), ("Garden Notes", "densest-block"))
        self.assertIn("gardens", r["text"])
        self.assertEqual(r["text"].count("gardens"), 8)  # sidebar (12 would mean it was included)
        art = H.extract_main_text(html=f"<body><article><h1>T</h1><p>{filler}</p></article><article><p>short</p></article></body>")
        self.assertEqual(art["method"], "article")
        self.assertNotIn("short", art["text"])

    def test_bad_input_and_limits(self):
        with self.assertRaises(ValueError):
            H.html_to_markdown()
        with self.assertRaises(ValueError):
            H.html_to_markdown(html="<p>x", base_url="ftp://x")
        with self.assertRaises(ValueError):
            H.html_to_markdown(html="<p>x", max_chars=5)
        with self.assertRaises(ValueError):
            H.html_to_markdown(html="<div>" * 500)
        long = H.html_to_markdown(html="<p>" + "word " * 5000 + "</p>", max_chars=200)
        self.assertIn("truncated", long)

    def test_path_sandbox(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "a.html"), "w") as f:
                f.write("<h2>Hi</h2>")
            old = os.environ.get("MCP_ROOT")
            os.environ["MCP_ROOT"] = d
            try:
                self.assertEqual(H.html_to_markdown(path="a.html"), "## Hi\n")
                with self.assertRaises(ValueError):
                    H.html_to_markdown(path="../x.html")
            finally:
                if old is None:
                    del os.environ["MCP_ROOT"]
                else:
                    os.environ["MCP_ROOT"] = old

    def test_protocol(self):
        out = rpc("html_to_markdown.py", [call("html_to_markdown", {"html": "<h1>T</h1><p>x</p>"}), call("strip_tags", {"html": "<b>a</b>"}), call("extract_main_text", {})])
        self.assertEqual(text(out[2]), "# T\n\nx\n")
        self.assertEqual(text(out[3]), "a")
        self.assertTrue(is_error(out[4]))


if __name__ == "__main__":
    unittest.main()
