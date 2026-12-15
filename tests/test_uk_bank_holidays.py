import datetime as dt, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "servers"))
sys.path.insert(0, os.path.dirname(__file__))
import uk_bank_holidays as m
from helpers import rpc, call, is_error

D = dt.date.fromisoformat
FIX = {
    "england-and-wales": {"division": "england-and-wales", "events": [
        {"title": "Good Friday", "date": "2026-04-03", "notes": "", "bunting": False},
        {"title": "Easter Monday", "date": "2026-04-06", "notes": "", "bunting": True},
        {"title": "Christmas Day", "date": "2026-12-25", "notes": "", "bunting": True},
        {"title": "Boxing Day", "date": "2026-12-28", "notes": "Substitute day", "bunting": True},
        {"title": "New Year's Day", "date": "2027-01-01", "notes": "", "bunting": True},
        {"title": "bad", "date": "not-a-date"}]},
    "scotland": {"division": "scotland", "events": [{"title": "2nd January", "date": "2026-01-02", "notes": ""}, {"title": "Christmas Day", "date": "2026-12-25", "notes": ""}]},
    "northern-ireland": {"division": "northern-ireland", "events": []},
}
EW = m.parse(FIX, "england-and-wales")


class Holidays(unittest.TestCase):
    def test_parse_sorted_and_skips_bad(self):
        self.assertEqual(len(EW), 5)
        self.assertEqual([e["date"] for e in EW], sorted(e["date"] for e in EW))
        self.assertEqual(m.coverage(EW), ("2026-04-03", "2027-01-01"))

    def test_is_holiday(self):
        self.assertTrue(m.check_holiday(D("2026-12-28"), EW)["is_bank_holiday"])
        r = m.check_holiday(D("2026-12-29"), EW)
        self.assertFalse(r["is_bank_holiday"]); self.assertNotIn("warning", r)
        self.assertIn("warning", m.check_holiday(D("2035-01-01"), EW))

    def test_divisions_differ(self):
        sc = m.parse(FIX, "scotland")
        self.assertTrue(m.check_holiday(D("2026-01-02"), sc)["is_bank_holiday"])
        self.assertFalse(m.check_holiday(D("2026-01-02"), EW)["is_bank_holiday"])

    def test_next(self):
        self.assertEqual(m.next_holiday(D("2026-04-04"), EW)["title"], "Easter Monday")
        self.assertEqual(m.next_holiday(D("2026-12-25"), EW)["title"], "Christmas Day")  # on or after
        self.assertIsNone(m.next_holiday(D("2027-02-01"), EW))

    def test_working_days(self):
        # Mon 2026-12-21 to Mon 2026-12-28: Mon-Fri (5) then Sat/Sun, Christmas Fri 25 is a holiday -> 4, end excluded
        self.assertEqual(m.working_days(D("2026-12-21"), D("2026-12-28"), EW), 4)
        self.assertEqual(m.working_days(D("2026-12-21"), D("2026-12-29"), EW), 4)   # 28th is a holiday (Monday)
        self.assertEqual(m.working_days(D("2026-12-21"), D("2026-12-29"), EW, include_end=True), 5)  # Tue 29 counted
        self.assertEqual(m.working_days(D("2026-12-21"), D("2026-12-21"), EW), 0)
        self.assertEqual(m.working_days(D("2026-12-26"), D("2026-12-27"), EW, include_end=True), 0)  # weekend
        with self.assertRaises(ValueError):
            m.working_days(D("2026-12-28"), D("2026-12-21"), EW)

    def test_bad_input(self):
        for fn, a in [(m.pdate, ("tomorrow",)), (m.pdiv, ("wales",)), (m.parse, ({}, "scotland")), (m.parse, (None, "scotland"))]:
            with self.assertRaises(ValueError):
                fn(*a)
        self.assertEqual(m.pdiv("Northern Ireland"), "northern-ireland")
        self.assertEqual(m.parse(FIX, "northern-ireland"), [])

    def test_protocol_validation_without_network(self):
        out = rpc("uk_bank_holidays.py", [call("is_bank_holiday", {"date": "garbage"}), call("working_days_between", {"start": "2026-01-01"}),
                                          call("working_days_between", {"start": "2026-01-01", "end": "2026-01-02", "division": "mars"})])
        self.assertTrue(all(is_error(out[i]) for i in (2, 3, 4)))


if __name__ == "__main__":
    unittest.main()
