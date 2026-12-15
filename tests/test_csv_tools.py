import json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "servers"))
sys.path.insert(0, os.path.dirname(__file__))
import csv_tools as C
from helpers import rpc, call, data, is_error

CSV = "name,age,city,score\nAnn,34,London,1200.50\nBob,29,Leeds,\nAnn,34,London,1200.50\nCy Smith,41,London,\"1,000\"\n"


class CsvTools(unittest.TestCase):
    def test_detect(self):
        self.assertEqual(C.detect_delimiter("a;b;c\n1;2;3\n4;5;6")["delimiter"], ";")
        self.assertEqual(C.detect_delimiter("a\tb\n1\t2")["delimiter"], "tab")
        self.assertTrue(C.detect_delimiter(CSV)["first_row_looks_like_header"])

    def test_profile(self):
        r = C.profile(CSV)
        cols = {c["name"]: c for c in r["columns_profile"]}
        self.assertEqual(cols["age"]["type"], "integer")
        self.assertEqual(cols["score"]["nulls"], 1)
        self.assertEqual(cols["city"]["unique"], 2)
        self.assertEqual(r["duplicate_rows"], 1)

    def test_dedupe(self):
        r = C.dedupe(CSV)
        self.assertEqual(r["removed"], 1)
        r = C.dedupe(CSV, by=["city"], ignore_case=True)
        self.assertEqual(r["rows_out"], 2)
        with self.assertRaises(ValueError):
            C.dedupe(CSV, by=["nope"])

    def test_filter(self):
        r = C.filter_rows(["age > 30", "city == London"], CSV)
        self.assertEqual(r["rows_matched"], 3)
        self.assertEqual(C.filter_rows(["name contains smith"], CSV, ignore_case=True)["rows_matched"], 1)
        self.assertEqual(C.filter_rows(["score is empty"], CSV)["rows_matched"], 1)
        self.assertEqual(C.filter_rows(["age < 30", "city = London"], CSV, match="any")["rows_matched"], 4)
        with self.assertRaises(ValueError):
            C.filter_rows(["age ~~ 3"], CSV)
        with self.assertRaises(ValueError):
            C.filter_rows(["__import__('os')"], CSV)

    def test_filter_no_eval(self):
        # conditions are data: a value that looks like code is just compared as text
        self.assertEqual(C.filter_rows(["name == __import__('os').getcwd()"], CSV)["rows_matched"], 0)

    def test_stats(self):
        r = C.column_stats(CSV, columns=["age"])["stats"]["age"]
        self.assertEqual(r["count"], 4); self.assertEqual(r["median"], 34); self.assertEqual(r["max"], 41)
        sc = C.column_stats(CSV, columns=["score"])["stats"]["score"]
        self.assertEqual(sc["missing"], 1); self.assertEqual(sc["count"], 3)  # "1,000" parsed as 1000

    def test_convert(self):
        r = C.to_json(CSV, max_rows=2)
        self.assertTrue(r["truncated"]); self.assertEqual(r["records"][0]["age"], 34); self.assertIsNone(r["records"][1]["score"])
        md = C.to_markdown_table("a,b\n1,x|y\n")
        self.assertIn("x\\|y", md)
        self.assertEqual(C.to_json("1,2\n3,4", has_header=False)["records"][0], {"col1": 1, "col2": 2})

    def test_bad_input(self):
        for bad in ("", "\n\n"):
            with self.assertRaises(ValueError):
                C.profile(bad)
        with self.assertRaises(ValueError):
            C.profile()
        with self.assertRaises(ValueError):
            C.profile("a,b", delimiter="ab")
        with self.assertRaises(ValueError):
            C.profile("a,b", "x.csv")

    def test_ragged_and_dup_headers(self):
        names, rows, info = C.load("a,a,\n1,2\n1,2,3,4\n", None)
        self.assertEqual(names[:2], ["a", "a_2"]); self.assertEqual(info["ragged_rows"], 1)

    def test_sandbox_file(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "x.csv"), "w") as f:
                f.write(CSV)
            os.environ["MCP_ROOT"] = d
            try:
                self.assertEqual(C.profile(path="x.csv")["rows"], 4)
                with self.assertRaises(ValueError):
                    C.profile(path="../x.csv")
            finally:
                del os.environ["MCP_ROOT"]

    def test_protocol(self):
        out = rpc("csv_tools.py", [{"method": "tools/list"}, call("profile", {"text": CSV}),
                                   call("filter_rows", {"text": CSV, "conditions": ["age > 30"]}), call("filter_rows", {"text": CSV})])
        self.assertEqual(len(out[2]["result"]["tools"]), 7)
        self.assertEqual(data(out[3])["rows"], 4)
        self.assertEqual(data(out[4])["rows_matched"], 3)
        self.assertTrue(is_error(out[5]))


if __name__ == "__main__":
    unittest.main()
