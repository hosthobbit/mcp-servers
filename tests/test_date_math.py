import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "servers"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import date_math as D
from helpers import rpc, call, data, is_error


class DateMath(unittest.TestCase):
    def test_add_subtract_month_clamping(self):
        self.assertEqual(D.add("2026-01-31", months=1)["result"]["date"], "2026-02-28")
        self.assertEqual(D.add("2028-01-31", months=1)["result"]["date"], "2028-02-29")
        self.assertEqual(D.subtract("2026-03-31", months=1)["result"]["date"], "2026-02-28")
        self.assertEqual(D.add("2024-02-29", years=1)["result"]["date"], "2025-02-28")
        r = D.add("2026-01-15", months=1, weeks=2, days=3)  # 15 Feb + 17 days = 4 Mar
        self.assertEqual(r["result"]["date"], "2026-03-04")
        self.assertEqual(r["result"]["weekday"], "Wednesday")
        self.assertEqual(D.add("2026-12-31", days=1)["result"]["date"], "2027-01-01")

    def test_diff(self):
        r = D.diff("2024-02-29", "2026-03-15")
        self.assertEqual((r["years"], r["months"], r["days"]), (2, 0, 15))  # 29 Feb 2024 + 2y clamps to 28 Feb 2026, then 15 days to 15 Mar
        self.assertEqual(r["total_days"], 745)

    def test_diff_simple_and_negative(self):
        r = D.diff("2026-01-01", "2026-03-01")
        self.assertEqual((r["total_days"], r["whole_months"], r["months"], r["days"]), (59, 2, 2, 0))
        self.assertEqual((r["weeks"], r["extra_days"]), (8, 3))
        n = D.diff("2026-03-01", "2026-01-01")
        self.assertEqual((n["total_days"], n["months"]), (-59, -2))
        self.assertEqual(D.diff("2026-01-31", "2026-02-28")["whole_months"], 1)  # clamped month end counts as a full month

    def test_business_days(self):
        # Mon 2026-01-05 to Mon 2026-01-12 (excluded): Mon-Fri = 5 days
        self.assertEqual(D.business_days_between("2026-01-05", "2026-01-12")["business_days"], 5)
        r = D.business_days_between("2026-01-05", "2026-01-12", holidays=["2026-01-07", "2026-01-10"])  # Wed holiday; Sat ignored
        self.assertEqual((r["business_days"], r["holidays_applied"]), (4, 1))
        self.assertEqual(D.business_days_between("2026-01-12", "2026-01-05")["business_days"], -5)
        self.assertEqual(D.business_days_between("2026-01-05", "2026-01-12", weekend=[4, 5])["business_days"], 5)  # Fri/Sat weekend
        self.assertEqual(D.add_business_days("2026-01-09", 1)["result"]["date"], "2026-01-12")  # Fri + 1 = Mon
        self.assertEqual(D.add_business_days("2026-01-09", 1, holidays=["2026-01-12"])["result"]["date"], "2026-01-13")
        self.assertEqual(D.add_business_days("2026-01-12", -1)["result"]["date"], "2026-01-09")
        self.assertEqual(D.add_business_days("2026-01-10", 0)["result"]["date"], "2026-01-10")
        self.assertEqual(D.add_business_days("2026-01-10", 1)["result"]["date"], "2026-01-12")  # Saturday + 1 = Monday
        self.assertEqual(D.add_business_days("2026-01-05", 10)["result"]["date"], "2026-01-19")

    def test_weekday_isoweek_quarter(self):
        w = D.weekday("2026-12-15")
        self.assertEqual((w["weekday"], w["day_of_year"], w["is_leap_year"]), ("Tuesday", 349, False))
        self.assertEqual(D.weekday("2000-02-29")["day_of_year"], 60)
        i = D.iso_week("2027-01-01")  # Friday, belongs to ISO week 53 of 2026
        self.assertEqual((i["iso_year"], i["iso_week"], i["week_start_monday"]), (2026, 53, "2026-12-28"))
        q = D.quarter_bounds("2026-05-17")
        self.assertEqual((q["quarter"], q["start"], q["end"]), (2, "2026-04-01", "2026-06-30"))
        f = D.quarter_bounds("2026-02-10", fiscal_start_month=4)  # FY starting April: Jan-Mar is Q4
        self.assertEqual((f["quarter"], f["start"], f["end"], f["fiscal_year_starts"]), (4, "2026-01-01", "2026-03-31", "2025-04-01"))
        f = D.quarter_bounds("2026-11-30", fiscal_start_month=11)
        self.assertEqual((f["quarter"], f["start"], f["end"]), (1, "2026-11-01", "2027-01-31"))

    def test_age_and_countdown(self):
        a = D.age("1990-06-15", on="2026-06-14")
        self.assertEqual((a["years"], a["months"], a["days"]), (35, 11, 30))
        self.assertEqual(a["next_birthday"]["date"], "2026-06-15")
        self.assertEqual(a["next_birthday"]["days_until"], 1)
        b = D.age("1990-06-15", on="2026-06-15")
        self.assertTrue(b["birthday_today"]); self.assertEqual(b["years"], 36); self.assertEqual(b["next_birthday"]["date"], "2027-06-15")
        leap = D.age("2024-02-29", on="2026-02-28")
        self.assertEqual(leap["years"], 2)  # treated as 28 Feb in non-leap years
        c = D.countdown("2026-12-25", from_date="2026-12-15")
        self.assertEqual((c["calendar_days"], c["business_days"], c["status"]), (10, 8, "in the future"))  # Tue 15th .. Thu 24th, minus 1 weekend
        self.assertEqual(D.countdown("2026-12-10", from_date="2026-12-15")["calendar_days"], -5)
        self.assertEqual(D.countdown("2026-12-15", from_date="2026-12-15")["status"], "today")

    def test_bad_input(self):
        for bad in ["15/12/2026", "2026-02-30", "2026-1-5", "tomorrow", "", None, "2026-12-15T10:00"]:
            with self.assertRaises(ValueError, msg=str(bad)):
                D.weekday(bad)
        with self.assertRaises(ValueError):
            D.add("2026-01-01", months=1.5)
        with self.assertRaises(ValueError):
            D.add("9999-12-31", days=1)
        with self.assertRaises(ValueError):
            D.age("2030-01-01", on="2026-01-01")
        with self.assertRaises(ValueError):
            D.business_days_between("2026-01-01", "2026-01-05", weekend=[7])
        with self.assertRaises(ValueError):
            D.business_days_between("0001-01-01", "9999-01-01")
        with self.assertRaises(ValueError):
            D.quarter_bounds("2026-01-01", fiscal_start_month=13)

    def test_protocol(self):
        out = rpc("date_math.py", [call("diff", {"start": "2026-01-01", "end": "2026-12-25"}), call("weekday", {"date": "nope"}), {"method": "tools/list"}])
        self.assertEqual(data(out[2])["total_days"], 358)
        self.assertTrue(is_error(out[3]))
        self.assertEqual(len(out[4]["result"]["tools"]), 10)


if __name__ == "__main__":
    unittest.main()
