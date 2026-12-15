import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "servers"))
sys.path.insert(0, os.path.dirname(__file__))
import uk_vat as m
from helpers import rpc, call, data, is_error


class Vat(unittest.TestCase):
    def test_add_remove(self):
        self.assertEqual(m.add("100", "standard"), {"net": "100.00", "vat": "20.00", "gross": "120.00", "rate_percent": "20"})
        self.assertEqual(m.add(0.1, 5)["vat"], "0.01")      # 0.005 rounds half up, float input handled via str
        self.assertEqual(m.add("10.05", 20)["vat"], "2.01")
        r = m.remove("120", "standard")
        self.assertEqual((r["net"], r["vat"]), ("100.00", "20.00"))
        r = m.remove("1.00", 20)
        self.assertEqual((r["net"], r["vat"]), ("0.83", "0.17"))
        self.assertEqual(m.remove("50", "zero")["vat"], "0.00")

    def test_string_money_and_negative(self):
        self.assertEqual(m.add("£1,000.00", 20)["gross"], "1200.00")
        self.assertEqual(m.add("-50", 20)["vat"], "-10.00")   # credit notes

    def test_breakdown(self):
        r = m.breakdown([{"net": "100", "rate": "standard"}, {"net": "50", "rate": "reduced"}, {"gross": "30", "rate": "zero"},
                         {"gross": "12", "rate": 20}, {"net": "10"}])
        by = {x["rate_percent"]: x for x in r["by_rate"]}
        self.assertEqual(by["20"]["net"], "120.00")   # 100 + 10 + 12/1.2
        self.assertEqual(by["20"]["vat"], "24.00")
        self.assertEqual(by["5"]["vat"], "2.50")
        self.assertEqual(by["0"]["gross"], "30.00")
        self.assertEqual(r["total_gross"], "226.50")
        self.assertIn("check the official source", r["note"].lower())

    def test_threshold(self):
        r = m.threshold_check(["8000"] * 12, 90000)
        self.assertTrue(r["over_threshold"] is True and not r["threshold_is_default"])
        r = m.threshold_check([7000] * 12)
        self.assertFalse(r["over_threshold"])
        self.assertTrue(r["threshold_is_default"])
        self.assertEqual(r["headroom"], str(m.fmt(m.DEFAULT_REGISTRATION_THRESHOLD - 84000)))
        self.assertIn("Default threshold", r["note"])

    def test_bad_input(self):
        for fn, a in [(m.add, ("abc", 20)), (m.add, (True, 20)), (m.add, ("NaN", 20)), (m.add, (10, 150)), (m.add, (10, "weird")),
                      (m.breakdown, ([],)), (m.breakdown, ([{"net": 1, "gross": 1}],)), (m.breakdown, ([{"rate": 20}],)), (m.breakdown, (["x"],)),
                      (m.threshold_check, ([1] * 11,)), (m.threshold_check, ([1] * 11 + [-5],)), (m.add, ("1e99", 20))]:
            with self.assertRaises(ValueError, msg=str(a)):
                fn(*a)

    def test_protocol(self):
        out = rpc("uk_vat.py", [call("vat_add", {"net": 100}), call("rates"), call("vat_remove", {"gross": "x"}),
                                call("registration_threshold_check", {"monthly_turnovers": [1000] * 12, "threshold": 5000})])
        self.assertEqual(data(out[2])["gross"], "120.00")
        r = data(out[3])
        self.assertEqual((r["standard_percent"], r["reduced_percent"], r["zero_percent"]), ("20", "5", "0"))
        self.assertIn("gov.uk", r["source"])
        self.assertTrue(is_error(out[4]))
        self.assertTrue(data(out[5])["over_threshold"])


if __name__ == "__main__":
    unittest.main()
