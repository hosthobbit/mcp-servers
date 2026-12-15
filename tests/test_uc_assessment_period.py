import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "servers"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import uc_assessment_period as U
from helpers import rpc, call, data, is_error


def per(sd, d):
    p = U.period_for_date(sd, d)["period"]
    return p["start"], p["end"]


class Periods(unittest.TestCase):
    def test_example(self):
        self.assertEqual(per(8, "2026-12-10"), ("2026-12-08", "2027-01-07"))
        self.assertEqual(U.period_for_date(8, "2026-12-10")["period"]["days"], 31)

    def test_boundaries(self):
        self.assertEqual(per(8, "2026-12-08"), ("2026-12-08", "2027-01-07"))
        self.assertEqual(per(8, "2026-12-07"), ("2026-11-08", "2026-12-07"))
        self.assertEqual(per(8, "2027-01-07"), ("2026-12-08", "2027-01-07"))
        self.assertEqual(per(8, "2027-01-08"), ("2027-01-08", "2027-02-07"))
        self.assertEqual(per(1, "2026-12-31"), ("2026-12-01", "2026-12-31"))
        self.assertEqual(per(1, "2026-01-01"), ("2026-01-01", "2026-01-31"))

    def test_short_months(self):
        self.assertEqual(per(31, "2026-02-28"), ("2026-02-28", "2026-03-30"))
        self.assertEqual(per(31, "2026-03-30"), ("2026-02-28", "2026-03-30"))
        self.assertEqual(per(31, "2026-03-31"), ("2026-03-31", "2026-04-29"))
        self.assertEqual(per(31, "2026-04-30"), ("2026-04-30", "2026-05-30"))
        self.assertEqual(per(30, "2028-02-29"), ("2028-02-29", "2028-03-29"))  # leap year
        self.assertEqual(per(29, "2026-02-15"), ("2026-01-29", "2026-02-27"))

    def test_continuity_no_gaps_or_overlaps(self):
        from datetime import date, timedelta
        for sd in range(1, 32):
            prev_end = None
            d = date(2026, 1, 1)
            while d < date(2029, 1, 1):
                a, b = U.period_of(sd, d)
                self.assertTrue(a <= d <= b)
                if prev_end and a.toordinal() != prev_end.toordinal() + 1 and a != U.period_of(sd, d - timedelta(days=1))[0]:
                    self.fail(f"gap at start day {sd} date {d}")
                prev_end = b
                d += timedelta(days=1)

    def test_list_periods(self):
        r = U.list_periods(31, "2026-01", count=4)["periods"]
        self.assertEqual([(p["start"], p["end"]) for p in r], [("2026-01-31", "2026-02-27"), ("2026-02-28", "2026-03-30"),
                                                               ("2026-03-31", "2026-04-29"), ("2026-04-30", "2026-05-30")])
        self.assertEqual(len(U.list_periods(8, "2026-12", count=24)["periods"]), 24)
        self.assertEqual(U.list_periods(8, "2026-12", count=2)["periods"][1]["start"], "2027-01-08")

    def test_days_left(self):
        r = U.days_left(8, today="2026-12-10")
        self.assertEqual((r["day_number_in_period"], r["days_left_after_today"], r["days_left_including_today"], r["next_period_starts"]), (3, 28, 29, "2027-01-08"))
        self.assertEqual(U.days_left(8, today="2027-01-07")["days_left_after_today"], 0)
        self.assertIn("today", U.days_left(8))

    def test_bad_input(self):
        for sdv in (0, 32, -1, 8.0, "8", None, True):
            with self.assertRaises(ValueError, msg=str(sdv)):
                U.period_for_date(sdv, "2026-12-10")
        for bad in ("10/12/2026", "2026-02-30", "", None, "1800-01-01"):
            with self.assertRaises(ValueError, msg=str(bad)):
                U.period_for_date(8, bad)
        for kw in ({"count": 0}, {"count": 25}, {"count": True}):
            with self.assertRaises(ValueError):
                U.list_periods(8, "2026-12", **kw)
        for m in ("2026-13", "2026-1", "Dec 2026", None):
            with self.assertRaises(ValueError, msg=str(m)):
                U.list_periods(8, m)

    def test_source_and_no_advice_text(self):
        r = U.period_for_date(8, "2026-12-10")["note"]
        self.assertIn("https://www.gov.uk/universal-credit", r); self.assertIn("not re-fetched", r)
        for t in U.s.tools.values():
            self.assertIn("Not advice", t["spec"]["description"] if t["spec"]["name"] != "split_by_period" else t["spec"]["description"])


class Split(unittest.TestCase):
    E = [{"date": "2026-12-08", "amount": "100.10", "kind": "income"}, {"date": "2026-12-20", "amount": 0.2, "kind": "income"},
         {"date": "2026-12-21", "amount": "40.05", "kind": "expense"}, {"date": "2026-12-07", "amount": "5", "kind": "expense"},
         {"date": "2027-01-08", "amount": 10, "kind": "income"}, {"date": "2026-12-09", "amount": "1.5"}]

    def test_totals(self):
        r = U.split_by_period(8, self.E)
        self.assertEqual(len(r["periods"]), 3)
        p0, p1, p2 = r["periods"]
        self.assertEqual((p0["start"], p0["income_total"], p0["expense_total"]), ("2026-11-08", "0", "5"))
        self.assertEqual((p1["start"], p1["end"], p1["income_total"], p1["expense_total"], p1["unclassified_total"], p1["entries"]),
                         ("2026-12-08", "2027-01-07", "100.30", "40.05", "1.5", 4))  # 100.10 + 0.2 exact, no float drift
        self.assertEqual(p2["income_total"], "10")
        self.assertEqual(r["overall"], {"income_total": "110.30", "expense_total": "45.05", "unclassified_total": "1.5"})

    def test_bad_amounts(self):
        for bad in ("NaN", "Infinity", "-inf", float("nan"), float("inf"), "abc", "", "1,000", None, True, [1], {"a": 1}, "1e999999", 10**14):
            with self.assertRaises(ValueError, msg=repr(bad)):
                U.split_by_period(8, [{"date": "2026-12-10", "amount": bad}])

    def test_bad_entries(self):
        for bad in ([], "x", [1], [{"date": "2026-12-10"}], [{"amount": 1}], [{"date": "2026-12-10", "amount": 1, "kind": "gift"}],
                    [{"date": "2026-12-99", "amount": 1}], [{"date": "2026-12-10", "amount": 1}] * 2001):
            with self.assertRaises(ValueError, msg=str(bad)[:40]):
                U.split_by_period(8, bad)


class Protocol(unittest.TestCase):
    def test_protocol(self):
        out = rpc("uc_assessment_period.py", [call("period_for_date", {"start_day": 8, "date": "2026-12-10"}),
                                               call("split_by_period", {"start_day": 8, "entries": [{"date": "2026-12-10", "amount": "NaN"}]}),
                                               call("days_left", {"start_day": 8, "today": "2026-12-10"}), {"method": "tools/list"}])
        self.assertEqual(data(out[2])["period"], {"start": "2026-12-08", "end": "2027-01-07", "days": 31})
        self.assertTrue(is_error(out[3]))
        self.assertEqual(data(out[4])["days_left_after_today"], 28)
        self.assertEqual({t["name"] for t in out[5]["result"]["tools"]}, {"period_for_date", "list_periods", "days_left", "split_by_period"})


if __name__ == "__main__":
    unittest.main()
