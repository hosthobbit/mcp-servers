import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "servers"))
sys.path.insert(0, os.path.dirname(__file__))
import money_math as m
from decimal import Decimal
from helpers import rpc, call, data, is_error


class Money(unittest.TestCase):
    def test_split_bill_exact(self):
        r = m.split_bill_calc("100", 3, 10)
        self.assertEqual((r["tip"], r["total_with_tip"]), ("10.00", "110.00"))
        self.assertEqual(r["shares"], ["36.67", "36.67", "36.66"])
        self.assertEqual(sum(Decimal(x) for x in r["shares"]), Decimal("110.00"))
        self.assertEqual(m.split_bill_calc(0.1 + 0.2, 1)["shares"], ["0.30"])
        self.assertEqual(len(m.split_bill_calc(100, 200)["shares"]), 50)

    def test_percent_change(self):
        self.assertEqual(m.pct_change(80, 100)["percent_change"], "25")
        self.assertEqual(m.pct_change(100, 75)["direction"], "decrease")
        self.assertEqual(m.pct_change(3, 4)["percent_change"], "33.3333")
        self.assertEqual(m.pct_change(5, 5)["percent_change"], "0")

    def test_margin_markup(self):
        r = m.margin_markup(cost=60, price=100)
        self.assertEqual((r["profit"], r["margin_percent"], r["markup_percent"]), ("40.00", "40.00", "66.67"))
        self.assertEqual(m.margin_markup(cost=50, markup_percent=100)["price"], "100.00")
        r = m.margin_markup(price=200, margin_percent=25)
        self.assertEqual((r["cost"], r["profit"]), ("150.00", "50.00"))
        for kw in ({"cost": 1}, {"cost": 1, "price": 2, "margin_percent": 3}, {"price": 1, "markup_percent": 5}, {"price": 10, "margin_percent": 100}):
            with self.assertRaises(ValueError, msg=str(kw)):
                m.margin_markup(**kw)

    def test_compound(self):
        r = m.compound(1000, 5, 10, 1)
        self.assertEqual(r["final_balance"], "1628.89")
        r = m.compound(0, 0, 2, 12, 100)
        self.assertEqual((r["final_balance"], r["interest_earned"]), ("2400.00", "0.00"))
        self.assertEqual(len(m.compound(1, 1, 3, 12)["by_year"]), 3)
        for a in [(1, 5, 0.5, 1), (1, 5, 101), (1, 5, 10, 0), (-1, 5, 1), (1, 5, 100, 366)]:
            with self.assertRaises(ValueError, msg=str(a)):
                m.compound(*a)

    def test_loan(self):
        r = m.loan(10000, 6, years=1, max_rows=3)
        self.assertEqual(r["monthly_payment"], "860.66")
        self.assertEqual(len(r["schedule"]), 3); self.assertTrue(r["schedule_truncated"])
        full = m.loan(10000, 6, months=12, max_rows=120)
        self.assertEqual(full["schedule"][-1]["balance"], "0.00")
        self.assertEqual(Decimal(full["total_paid"]) - Decimal(full["total_interest"]), Decimal("10000.00"))
        z = m.loan(1200, 0, months=12)
        self.assertEqual((z["monthly_payment"], z["total_interest"]), ("100.00", "0.00"))
        self.assertEqual(len(m.loan(250000, 4.5, years=25, max_rows=999 if False else 120)["schedule"]), 120)
        for kw in ({"principal": 1000, "rate": 5}, {"principal": 1000, "rate": 5, "years": 1, "months": 12}, {"principal": 0, "rate": 5, "years": 1},
                   {"principal": 1000, "rate": -1, "years": 1}, {"principal": 1000, "rate": 5, "years": 1.55}, {"principal": 1000, "rate": 5, "months": 99999}):
            with self.assertRaises(ValueError, msg=str(kw)):
                m.loan(kw["principal"], kw["rate"], kw.get("years"), kw.get("months"))

    def test_format_and_round(self):
        self.assertEqual(m.gbp("1234.5"), "£1,234.50")
        self.assertEqual(m.gbp(-0.005), "-£0.01")
        self.assertEqual(m.gbp(1e6, symbol=False), "1,000,000.00")
        self.assertEqual(str(m.q(Decimal("2.5"), m.MODES["bankers"], 0)), "2")
        self.assertEqual(str(m.q(Decimal("2.5"), m.MODES["half_up"], 0)), "3")
        for bad in ("abc", True, None, "inf", "1e50"):
            with self.assertRaises(ValueError):
                m.gbp(bad)

    def test_protocol(self):
        out = rpc("money_math.py", [call("split_bill", {"total": 50, "people": 3}), call("round_money", {"value": "0.125", "mode": "bankers"}),
                                    call("round_money", {"value": "0.125", "mode": "up"}), call("format_gbp", {"value": 99.999}), call("split_bill", {"total": 5, "people": 0})])
        self.assertEqual(data(out[2])["shares"], ["16.67", "16.67", "16.66"])
        self.assertEqual(data(out[3])["result"], "0.12")
        self.assertTrue(is_error(out[4]))
        self.assertEqual(out[5]["result"]["content"][0]["text"], "£100.00")
        self.assertTrue(is_error(out[6]))


if __name__ == "__main__":
    unittest.main()
