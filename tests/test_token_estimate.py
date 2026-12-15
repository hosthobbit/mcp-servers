import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "servers"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import token_estimate as te
from helpers import rpc, call, data, is_error


class Estimate(unittest.TestCase):
    def test_prose_and_range(self):
        r = te.estimate_tokens("The quick brown fox jumps over the lazy dog. " * 10)
        self.assertTrue(90 <= r["tokens"] <= 160, r)
        self.assertLess(r["low"], r["tokens"]); self.assertGreater(r["high"], r["tokens"])

    def test_empty_and_auto_detects_code(self):
        self.assertEqual(te.estimate_tokens("")["tokens"], 0)
        code = "def f(x):\n    return {k: v for k, v in x.items() if v is not None}\n\nclass A:\n    pass\n"
        self.assertEqual(te.estimate_tokens(code)["kind_used"], "code")
        self.assertEqual(te.estimate_tokens("Hello there, how are you today?")["kind_used"], "prose")

    def test_cjk_and_bad_kind(self):
        self.assertGreaterEqual(te.estimate_tokens("你好世界" * 10)["tokens"], 40)
        with self.assertRaises(ValueError): te.estimate_tokens("x", "poetry")
        with self.assertRaises(ValueError): te.estimate_tokens(123)


class Budget(unittest.TestCase):
    chunks = ["a " * 40, "b " * 400, "c " * 40]

    def test_prefix_stops_skip_continues(self):
        p = te.fit_to_budget(self.chunks, 120)
        self.assertEqual(p["kept_indices"], [0])
        k = te.fit_to_budget(self.chunks, 120, strategy="skip")
        self.assertEqual(k["kept_indices"], [0, 2])
        l = te.fit_to_budget(self.chunks, 120, strategy="latest")
        self.assertEqual(l["kept_indices"], [2])

    def test_reserve_and_bad_input(self):
        self.assertEqual(te.fit_to_budget(self.chunks, 50, reserve=50)["kept_count"], 0)
        with self.assertRaises(ValueError): te.fit_to_budget("abc", 10)
        with self.assertRaises(ValueError): te.fit_to_budget(["a"], -1)
        with self.assertRaises(ValueError): te.fit_to_budget(["a"], 5, strategy="nope")


class Chunk(unittest.TestCase):
    def test_chunks_cover_text_with_overlap(self):
        text = " ".join(f"word{i}." for i in range(400))
        r = te.chunk_text(text, 60, overlap=10)
        self.assertGreater(r["count"], 3)
        self.assertEqual(r["chunks"][0]["start"], 0); self.assertEqual(r["chunks"][-1]["end"], len(text))
        for a, b in zip(r["chunks"], r["chunks"][1:]):
            self.assertLess(b["start"], a["end"])  # overlap
            self.assertGreater(b["start"], a["start"])

    def test_no_overlap_is_contiguous_and_paragraph_breaks(self):
        text = ("alpha beta gamma. " * 5 + "\n\n") * 6
        r = te.chunk_text(text, 40)
        self.assertEqual("".join(c["text"] for c in r["chunks"]), text)

    def test_bad_input(self):
        with self.assertRaises(ValueError): te.chunk_text("abc", 10, overlap=10)
        with self.assertRaises(ValueError): te.chunk_text("abc", 0)
        self.assertEqual(te.chunk_text("   ", 10)["count"], 0)

    def test_output_bounded(self):
        r = te.chunk_text("x " * 20000, 5)
        self.assertEqual(r["count"], 100); self.assertTrue(r["truncated"])


class Cost(unittest.TestCase):
    def test_cost(self):
        r = te.cost_estimate(1_000_000, 3, output_tokens=500_000, output_price_per_million=15, requests=2)
        self.assertEqual(r["cost_per_request"], 10.5); self.assertEqual(r["total_cost"], 21)

    def test_bad(self):
        for args in [(-1, 1), ("5", 1), (True, 1), (float("nan"), 1), (1, -2)]:
            with self.assertRaises(ValueError): te.cost_estimate(*args)


class Protocol(unittest.TestCase):
    def test_end_to_end(self):
        out = rpc("token_estimate.py", [call("estimate_tokens", {"text": "hello world"}), call("cost_estimate", {"tokens": 1000}),
                                        call("chunk_text", {"text": "a b c", "max_tokens": 1000}), {"method": "tools/list"}])
        self.assertGreaterEqual(data(out[2])["tokens"], 1)
        self.assertTrue(is_error(out[3]))  # missing required arg
        self.assertEqual(data(out[4])["count"], 1)
        self.assertEqual(len(out[5]["result"]["tools"]), 4)


if __name__ == "__main__":
    unittest.main()
