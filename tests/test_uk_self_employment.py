import datetime as dt, os, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "servers"))
sys.path.insert(0, os.path.dirname(__file__))
import uk_self_employment as m
from helpers import rpc, call, data, is_error

A = """Date,Description,Amount
2026-11-05,Fuel Shell 1234,-40.00
2026-11-08,Customer ACME inv 1,500.00
2026-11-20,Coffee,-3.50
2026-11-20,Coffee,-3.50
2026-12-02,Customer Bob inv 2,"1,200.50"
2026-12-08,Parts,-100.00
"""
B = """Preamble line
Date,Description,Amount
2026-11-20,Coffee,-3.50
2026-11-20,Coffee,-3.50
2026-12-02,Customer Bob inv 2,"1,200.50"
2026-12-08,Parts,-100.00
2026-12-09,Postage,-5.25
"""
C = "Transaction Date,Narrative,Paid out,Paid in\n01/12/2026,Rent,£50.00,\n03/12/2026,Sale,,£75.00\nbadrow,x,,\n"


def parse(t, **k):
    return m.parse_csv(t, **k)


class SelfEmp(unittest.TestCase):
    def test_parse_amount_formats(self):
        for raw, want in [("£1,234.50", "1234.50"), ("(12.50)", "-12.50"), ("-3", "-3"), ("10.00 DR", "-10.00"), ("5 CR", "5")]:
            self.assertEqual(str(m.parse_amount(raw)), want, raw)
        self.assertIsNone(m.parse_amount("abc")); self.assertIsNone(m.parse_amount(""))

    def test_autodetect_and_split_columns(self):
        rows, info = parse(C)
        self.assertEqual(len(rows), 2); self.assertEqual(info["rows_skipped_unparseable"], 1)
        self.assertEqual([str(r[1]) for r in rows], ["-50.00", "75.00"])
        self.assertEqual(rows[0][0], dt.date(2026, 12, 1))
        rows, info = parse(B)  # preamble skipped
        self.assertEqual(len(rows), 5)
        self.assertEqual(info["description_column"], "Description")

    def test_dedupe_across_files_keeps_in_file_repeats(self):
        a, _ = parse(A); b, _ = parse(B)
        kept, removed = m.dedupe([a, b])
        self.assertEqual(len(a) + len(b) - len(kept), len(removed))
        coffees = [r for r in kept if r[2] == "Coffee"]
        self.assertEqual(len(coffees), 2)       # two real coffees survive, the overlapping copy does not
        self.assertEqual(len(removed), 4)       # 2 coffees + Bob + Parts
        self.assertEqual(len(m.dedupe([a])[1]), 0)

    def test_summary_periods_separate_totals(self):
        a, _ = parse(A); b, _ = parse(B)
        r = m.summarise([a, b], 8)
        p = {x["period_start"]: x for x in r["periods"]}
        self.assertEqual(set(p), {"2026-10-08", "2026-11-08", "2026-12-08"})
        self.assertEqual((p["2026-10-08"]["income_total"], p["2026-10-08"]["expense_total"]), ("0.00", "40.00"))
        self.assertEqual((p["2026-11-08"]["income_total"], p["2026-11-08"]["expense_total"]), ("1700.50", "7.00"))
        self.assertEqual((p["2026-12-08"]["income_total"], p["2026-12-08"]["expense_total"]), ("0.00", "105.25"))
        self.assertEqual(r["duplicates_removed"], 4)
        self.assertNotIn("sample", r["periods"][0])
        self.assertIn("review", r["limits"])

    def test_redaction_and_sample_cap(self):
        a, _ = parse(A)
        r = m.summarise([a], 8, sample=2, do_redact=True)
        descs = [s["description"] for p in r["periods"] for s in p["sample"]]
        self.assertTrue(descs and all(d.endswith("***") for d in descs))
        self.assertTrue(all(len(p["sample"]) <= 2 for p in r["periods"]))
        self.assertNotIn("1234", str(m.redact("Fuel 1234")))
        self.assertEqual(m.summarise([a], 8, sample=1, do_redact=False)["periods"][0]["sample"][0]["description"], "Fuel Shell 1234")
        with self.assertRaises(ValueError):
            m.summarise([a], 8, sample=99)

    def test_mileage(self):
        r = m.mileage_claim(100, tax_year=2025)
        self.assertEqual(r["claim_gbp"], "45.00")
        self.assertEqual(m.mileage_claim(100, tax_year=2026)["claim_gbp"], "55.00")
        r = m.mileage_claim(2000, 9000, tax_year=2025)     # 1000 at 45p + 1000 at 25p
        self.assertEqual((r["claim_gbp"], r["miles_at_first_rate"], r["miles_at_25p"]), ("700.00", "1000", "1000"))
        self.assertEqual(m.mileage_claim(50, 12000)["claim_gbp"], "12.50")
        self.assertEqual(m.mileage_claim(100, vehicle="bicycle")["claim_gbp"], "20.00")
        self.assertIn("gov.uk", m.mileage_claim(1)["source"])
        for bad in [(-1,), ("x",), (10, -5), (True,), (10, 0, "tank")]:
            with self.assertRaises(ValueError):
                m.mileage_claim(*bad)

    def test_bad_csv(self):
        for t in ("", "foo,bar\n1,2\n", "Date,Description\n2026-01-01,x\n"):
            with self.assertRaises(ValueError):
                parse(t)
        with self.assertRaises(ValueError):
            parse(A, amount_col="nope")
        with self.assertRaises(ValueError):
            m.summarise([[]], start_day=40)

    def test_protocol_sandbox_and_files(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "a.csv"), "w") as f: f.write(A)
            with open(os.path.join(d, "b.csv"), "w") as f: f.write(B)
            env = {"MCP_ROOT": d}
            out = rpc("uk_self_employment.py", [call("summarise_bank_csv", {"path": "."}), call("list_periods", {"path": "a.csv"}),
                                                call("summarise_bank_csv", {"path": "../../etc/passwd"}), call("summarise_bank_csv", {"path": "missing.csv"}),
                                                call("mileage_claim", {"miles": 10, "tax_year": 2025})], env=env)
            r = data(out[2])
            self.assertEqual(r["duplicates_removed"], 4); self.assertEqual(len(r["files"]), 2)
            self.assertEqual(len(data(out[3])["periods"]), 3)
            self.assertTrue(is_error(out[4])); self.assertTrue(is_error(out[5]))
            self.assertEqual(data(out[6])["claim_gbp"], "4.50")


if __name__ == "__main__":
    unittest.main()
