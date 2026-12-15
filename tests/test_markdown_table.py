import json, os, sys, unittest
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "servers"))
sys.path.insert(0, HERE)
import markdown_table as T
from helpers import rpc, call, data, text, is_error


class Table(unittest.TestCase):
    def test_csv_to_table_escapes_pipes_and_quotes(self):
        out = T.csv_to_table(csv='name,note\n"a|b","line1\nline2"\nx,y\n', align="left,right")
        self.assertIn(r"a\|b", out)
        self.assertIn("line1<br>line2", out)
        lines = out.splitlines()
        self.assertEqual(len(lines), 4)
        self.assertTrue(lines[1].startswith("| :--"))
        self.assertTrue(lines[1].rstrip(" |").endswith(":"))
        self.assertEqual(len({len(l) for l in lines}), 1)  # equal width

    def test_csv_ragged_and_tsv(self):
        out = T.csv_to_table(csv="a\tb\tc\n1\t2\n", delimiter="\\t")
        self.assertEqual(len(T.split_row(out.splitlines()[2])), 3)

    def test_json_variants(self):
        out = T.json_to_table(json_text='[{"a":1,"b":"x"},{"a":2,"c":{"k":[1]},"b":null}]')
        self.assertEqual(T.split_row(out.splitlines()[0]), ["a", "b", "c"])
        self.assertIn('{"k":[1]}', out)
        self.assertIn("key", T.json_to_table(json_text='{"x": true}'))
        self.assertIn("value", T.json_to_table(json_text='[1,2]').splitlines()[0])
        self.assertEqual(len(T.json_to_table(json_text='[[1,2],[3,4]]').splitlines()), 3)

    def test_roundtrip_csv_and_json(self):
        csv_in = 'a,b\nx|y,"two\nlines"\n1,2\n'
        tbl = T.csv_to_table(csv=csv_in)
        self.assertEqual(T.table_to_csv(table=tbl), csv_in)
        objs = T.table_to_json(table=tbl)
        self.assertEqual(objs[0], {"a": "x|y", "b": "two\nlines"})
        self.assertEqual(T.table_to_json(table=tbl, infer_types=True)[1], {"a": 1, "b": 2})
        self.assertEqual(T.table_to_json(table=tbl, mode="arrays")[0], ["a", "b"])

    def test_json_duplicate_headers(self):
        r = T.table_to_json(table="| a | a | |\n|---|---|---|\n| 1 | 2 | 3 |")
        self.assertEqual(list(r[0]), ["a", "a_2", "column_3"])

    def test_format_messy_keeps_alignment_and_prose(self):
        messy = "Intro\n\n|Name|Qty|\n|:--|--:|\n|apple|3|\n|kiwi with long|12|extra\n\n```\n|a|b|\n|-|-|\n```\n"
        out = T.format_table(table=messy)
        self.assertTrue(out.startswith("Intro\n\n| Name"))
        self.assertIn("|-|-|", out)  # fence untouched
        rows = [l for l in out.splitlines() if l.startswith("| ") and "---" not in l][:3]
        self.assertEqual(len({len(r) for r in rows}), 1)
        self.assertIn("--:", out)
        self.assertIn("extra", out)

    def test_format_no_delimiter_row_and_none_found(self):
        out = T.format_table(table="a|b\n1|2")
        self.assertEqual(out.splitlines()[1].replace(" ", ""), "|---|---|")
        with self.assertRaises(ValueError):
            T.format_table(table="just prose")

    def test_sort(self):
        tbl = "| item | price |\n|---|---|\n| b | £10.50 |\n| a | £9 |\n| c |  |\n| d | £100 |"
        out = T.sort_by_column(table=tbl, column="price")
        self.assertEqual([r.split("|")[1].strip() for r in out.splitlines()[2:]], ["a", "b", "d", "c"])
        out = T.sort_by_column(table=tbl, column=2, descending=True)
        self.assertEqual([r.split("|")[1].strip() for r in out.splitlines()[2:]], ["d", "b", "a", "c"])
        text_sorted = T.sort_by_column(table=tbl, column="Item", descending=True)
        self.assertEqual(text_sorted.splitlines()[2].split("|")[1].strip(), "d")

    def test_transpose(self):
        out = T.transpose(table="| a | b |\n|---|---|\n| 1 | 2 |\n| 3 | 4 |")
        self.assertEqual([T.split_row(l) for l in out.splitlines() if "---" not in l], [["a", "1", "3"], ["b", "2", "4"]])

    def test_bad_input(self):
        bad = [(T.csv_to_table, {}), (T.csv_to_table, {"csv": ""}), (T.json_to_table, {"json_text": "{bad"}), (T.json_to_table, {"json_text": "3"}),
               (T.table_to_csv, {"table": "no pipes here"}), (T.sort_by_column, {"table": "|a|\n|-|\n|1|", "column": "zzz"}),
               (T.sort_by_column, {"table": "|a|\n|-|\n|1|", "column": 5}), (T.table_to_json, {"table": "|a|\n|-|\n|1|", "mode": "x"}),
               (T.csv_to_table, {"csv": "a,b", "align": "sideways"}), (T.csv_to_table, {"csv": "a", "delimiter": "ab"})]
        for fn, kw in bad:
            with self.assertRaises(ValueError, msg=(fn.__name__, kw)):
                fn(**kw)

    def test_protocol(self):
        out = rpc("markdown_table.py", [call("csv_to_table", {"csv": "a,b\n1,2"}), call("sort_by_column", {"table": "|a|\n|-|\n|2|\n|1|", "column": "a"}),
                                        call("transpose", {})])
        self.assertIn("| a", text(out[2]))
        self.assertTrue(text(out[3]).splitlines()[2].startswith("| 1"))
        self.assertTrue(is_error(out[4]))


if __name__ == "__main__":
    unittest.main()
