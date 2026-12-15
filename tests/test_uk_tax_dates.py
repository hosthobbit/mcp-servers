import datetime as dt, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "servers"))
sys.path.insert(0, os.path.dirname(__file__))
import uk_tax_dates as m
from helpers import rpc, call, data, is_error


class TaxDates(unittest.TestCase):
    def test_tax_year_boundaries(self):
        self.assertEqual(m.tax_year_for("2026-04-05")["tax_year"], "2025-26")
        self.assertEqual(m.tax_year_for("2026-04-06")["tax_year"], "2026-27")
        self.assertEqual(m.tax_year_for("2099-12-31")["end"], "2100-04-05")

    def test_tax_year_dates(self):
        r = m.tax_year_dates(1999)
        self.assertEqual((r["tax_year"], r["start"], r["end"]), ("1999-00", "1999-04-06", "2000-04-05"))
        self.assertEqual(m.tax_year_dates("2025.0")["start"], "2025-04-06")

    def test_sa_deadlines(self):
        r = m.self_assessment_deadlines(2026, as_of="2026-01-01")
        d = {x["name"]: x["date"] for x in r["deadlines"]}
        self.assertEqual(r["tax_year"], "2025-26")
        self.assertEqual(d["register_for_self_assessment"], "2026-10-05")
        self.assertEqual(d["paper_return"], "2026-10-31")
        self.assertEqual(d["online_return_and_balancing_payment"], "2027-01-31")
        self.assertEqual((d["payment_on_account_1"], d["payment_on_account_2"]), ("2026-01-31", "2026-07-31"))
        self.assertEqual([x["date"] for x in r["deadlines"]], sorted(d.values()))
        self.assertEqual(r["deadlines"][0]["days_from_as_of"], 30)

    def test_uc_period_basic_and_edges(self):
        r = m.uc_assessment_period("2026-12-15")
        self.assertEqual((r["current"]["start"], r["current"]["end"]), ("2026-12-08", "2027-01-07"))
        self.assertEqual(r["next"][0]["start"], "2027-01-08")
        self.assertEqual(len(r["next"]), 3)
        self.assertEqual(m.uc_assessment_period("2026-12-08")["current"]["start"], "2026-12-08")
        self.assertEqual(m.uc_assessment_period("2026-12-07")["current"]["start"], "2026-11-08")
        self.assertEqual(m.uc_assessment_period("2027-01-03")["current"]["start"], "2026-12-08")

    def test_uc_short_months(self):
        r = m.uc_assessment_period("2027-02-10", start_day=31, next_periods=2)
        self.assertEqual((r["current"]["start"], r["current"]["end"]), ("2027-01-31", "2027-02-27"))
        self.assertEqual(r["next"][0]["start"], "2027-02-28")
        self.assertEqual(r["next"][1]["start"], "2027-03-31")
        # contiguous: each start is the previous end plus one day
        r = m.uc_assessment_period("2028-01-01", start_day=30, next_periods=24)
        prev = r["current"]
        for p in r["next"]:
            self.assertEqual(dt.date.fromisoformat(p["start"]), dt.date.fromisoformat(prev["end"]) + dt.timedelta(days=1))
            prev = p

    def test_days_until(self):
        self.assertEqual(m.days_until("2026-12-25", "2026-12-15")["days"], 10)
        self.assertEqual(m.days_until("2026-12-01", "2026-12-15")["days"], -14)

    def test_bad_input(self):
        for fn, a in [(m.tax_year_for, ("26-04-05",)), (m.tax_year_for, ("2026-02-30",)), (m.tax_year_dates, (True,)), (m.tax_year_dates, (12,)),
                      (m.uc_assessment_period, ("2026-12-15", 0)), (m.uc_assessment_period, ("2026-12-15", 32)), (m.uc_assessment_period, ("2026-12-15", 8, 99)),
                      (m.self_assessment_deadlines, ("abc",))]:
            with self.assertRaises(ValueError, msg=str((fn.__name__, a))):
                fn(*a)

    def test_protocol(self):
        out = rpc("uk_tax_dates.py", [call("tax_year_for", {"date": "2026-04-06"}), call("tax_year_for", {"date": "nope"}), call("uc_assessment_period", {"date": "2026-12-15"})])
        self.assertEqual(data(out[2])["tax_year"], "2026-27")
        self.assertTrue(is_error(out[3]))
        self.assertEqual(data(out[4])["current"]["end"], "2027-01-07")


if __name__ == "__main__":
    unittest.main()
