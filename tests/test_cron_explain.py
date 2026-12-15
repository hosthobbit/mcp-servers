import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "servers"))
sys.path.insert(0, os.path.dirname(__file__))
import cron_explain as ce
from helpers import rpc, call, data, is_error


class Cron(unittest.TestCase):
    def test_explain_common(self):
        self.assertEqual(ce.explain("*/15 * * * *")["explanation"], "Every 15 minutes, every day".replace(", every day", ""))
        e = ce.explain("30 9 * * 1-5")["explanation"]
        self.assertIn("09:30", e); self.assertIn("Monday through Friday", e)
        self.assertIn("00:00", ce.explain("@daily")["explanation"])
        self.assertEqual(ce.explain("@hourly")["normalised"], "0 * * * *")
        self.assertIn("January", ce.explain("0 0 1 JAN,jul *")["explanation"])
        self.assertIn("09:00 and 17:00", ce.explain("0 9,17 * * *")["explanation"])
        self.assertIn("either one matches", ce.explain("0 0 1 * MON")["explanation"])

    def test_validation_errors(self):
        for bad in ["* * * *", "60 * * * *", "* 24 * * *", "* * 0 * *", "* * * 13 *", "5-1 * * * *", "*/0 * * * *",
                    "0 0 L * *", "0 0 ? * *", "0 0 * * FRI#2", "@reboot", "@sometimes", "", "* * * * * *", "a b c d e"]:
            r = ce.validate(bad) if bad else ce.validate(" ")
            self.assertFalse(r["valid"], bad)
        self.assertTrue(ce.validate("0 0 * * 7")["valid"])  # 7 = Sunday
        self.assertEqual(ce.parse_cron("0 0 * * 7")["dow"], [0])

    def test_never_and_leap(self):
        self.assertTrue(ce.validate("0 0 30 2 *")["never_runs"])
        self.assertTrue(ce.validate("0 0 31 4,6,9,11 *")["never_runs"])
        self.assertTrue(any("NEVER" in w for w in ce.explain("0 0 30 2 *")["warnings"]))
        self.assertFalse(ce.validate("0 0 29 2 *")["never_runs"])
        self.assertTrue(any("leap" in w for w in ce.explain("0 0 29 2 *")["warnings"]))
        r = ce.next_runs("0 0 30 2 *", 3, from_time="2026-01-01T00:00")
        self.assertEqual(r["runs"], []); self.assertIn("note", r)

    def test_next_runs_and_timezone(self):
        r = ce.next_runs("30 9 * * 1-5", 3, "UTC", "2026-12-04T10:00:00")  # Friday
        self.assertEqual([x["utc"][:16] for x in r["runs"]], ["2026-12-07T09:30", "2026-12-08T09:30", "2026-12-09T09:30"])
        # strictly after: exactly on a run time gives the next one
        r = ce.next_runs("0 12 * * *", 1, "UTC", "2026-06-01T12:00:00")
        self.assertTrue(r["runs"][0]["utc"].startswith("2026-06-02T12:00"))
        # Europe/London in summer is UTC+1
        r = ce.next_runs("0 9 * * *", 1, "Europe/London", "2026-07-01T00:00:00+00:00")
        self.assertTrue(r["runs"][0]["utc"].startswith("2026-07-01T08:00"))
        self.assertTrue(r["runs"][0]["local"].endswith("+01:00"))

    def test_dst_gap_skipped_and_fold_once(self):
        # UK clocks go forward 2027-03-28 at 01:00 -> 01:30 does not exist
        r = ce.next_runs("30 1 * * *", 3, "Europe/London", "2027-03-27T00:00:00+00:00")
        days = [x["local"][:10] for x in r["runs"]]
        self.assertNotIn("2027-03-28", days)
        # clocks go back 2026-10-25: 01:30 happens twice but runs once
        r = ce.next_runs("30 1 * * *", 3, "Europe/London", "2026-10-24T12:00:00+00:00")
        self.assertEqual([x["local"][:10] for x in r["runs"]], ["2026-10-25", "2026-10-26", "2026-10-27"])

    def test_bad_inputs(self):
        for kw in [{"n": 0}, {"n": 101}, {"n": "x"}, {"timezone": "Mars/Base"}, {"from_time": "yesterday"}]:
            with self.assertRaises(ValueError, msg=str(kw)):
                ce.next_runs("* * * * *", **kw)
        with self.assertRaises(ValueError):
            ce.overlap("* * * * *", "* * * * *", days=0)
        with self.assertRaises(ValueError):
            ce.overlap("* * * * *", "bad", days=1)

    def test_overlap(self):
        r = ce.overlap("0 * * * *", "0 */2 * * *", days=1, from_time="2026-05-31T23:59:00")
        self.assertEqual((r["runs_a"], r["runs_b"], r["simultaneous_starts"]), (24, 12, 12))
        r = ce.overlap("0 2 * * *", "30 2 * * *", days=3, from_time="2026-06-01T00:00:00")
        self.assertEqual(r["simultaneous_starts"], 0)
        r = ce.overlap("0 2 * * *", "30 2 * * *", days=3, from_time="2026-06-01T00:00:00", duration_a_minutes=45)
        self.assertEqual(r["overlapping_runs_of_a"], 3)
        r = ce.overlap("0 2 * * *", "30 2 * * *", days=3, from_time="2026-06-01T00:00:00", duration_a_minutes=20)
        self.assertEqual(r["overlapping_runs_of_a"], 0)

    def test_protocol(self):
        out = rpc("cron_explain.py", [call("explain", {"expression": "0 0 * * 0"}), call("validate", {"expression": "nope"}),
                                       call("next_runs", {"expression": "@hourly", "n": 2, "from_time": "2026-01-01T00:00:00"}),
                                       call("explain", {"expression": "1 2 3"})])
        self.assertIn("Sunday", data(out[2])["explanation"]); self.assertFalse(data(out[3])["valid"])
        self.assertEqual(len(data(out[4])["runs"]), 2); self.assertTrue(is_error(out[5]))


if __name__ == "__main__":
    unittest.main()
