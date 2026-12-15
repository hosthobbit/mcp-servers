import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "servers"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import time_zones as tz
from helpers import rpc, call, data, is_error


class TimeZones(unittest.TestCase):
    def test_convert_summer_and_winter(self):
        r = tz.convert("2026-06-10T12:00", "Europe/London", "America/New_York")  # BST +1, EDT -4 => 5h behind
        self.assertEqual(r["to"]["local"], "2026-06-10 07:00:00")
        self.assertEqual(r["to"]["utc_offset"], "-04:00")
        r = tz.convert("2026-01-10T12:00", "Europe/London", "Asia/Kolkata")  # +5:30
        self.assertEqual(r["to"]["local"], "2026-01-10 17:30:00")
        self.assertEqual(r["same_instant_utc"], "2026-01-10T12:00:00Z")

    def test_convert_offset_input_and_day_change(self):
        r = tz.convert("2026-01-10T23:00+00:00", "UTC", "Pacific/Auckland")  # +13 in January
        self.assertEqual(r["to"]["local"], "2026-01-11 12:00:00")
        self.assertEqual(r["day_difference"], 1)

    def test_gap_and_overlap_flagged(self):
        gap = tz.convert("2026-03-29T01:30", "Europe/London", "UTC")
        self.assertIn("does not exist", gap["warning"])
        ov = tz.convert("2026-10-25T01:30", "Europe/London", "UTC")
        self.assertIn("happens twice", ov["warning"])
        self.assertEqual(ov["same_instant_utc"], "2026-10-25T00:30:00Z")  # first occurrence is BST
        self.assertNotIn("warning", tz.convert("2026-10-25T03:00", "Europe/London", "UTC"))

    def test_bad_input(self):
        for args in [("2026-13-01", "UTC", "UTC"), ("tomorrow", "UTC", "UTC"), ("2026-01-01T10:00", "Mars/Base", "UTC"),
                     ("2026-01-01T10:00", "UTC", "../etc/passwd"), ("2026-01-01T10:00", "", "UTC"), ("2026-02-30T10:00", "UTC", "UTC")]:
            with self.assertRaises(ValueError, msg=str(args)):
                tz.convert(*args)

    def test_dst_transitions(self):
        r = tz.dst_transitions("Europe/London", 2026)["transitions"]
        self.assertEqual([t["utc"] for t in r], ["2026-03-29T01:00:00Z", "2026-10-25T01:00:00Z"])
        self.assertEqual(r[0]["change_minutes"], 60)
        self.assertEqual(r[1]["direction"], "clocks go back")
        self.assertEqual(tz.dst_transitions("Asia/Kolkata", 2026)["transitions"], [])
        with self.assertRaises(ValueError):
            tz.dst_transitions("UTC", 1800)

    def test_meeting_overlap(self):
        # London 09-17 BST = 08-16Z; New York 09-17 EDT = 13-21Z => overlap 13:00-16:00Z
        r = tz.meeting_overlap(["Europe/London", "America/New_York"], "2026-06-10")
        self.assertEqual(len(r["shared_slots"]), 1)
        sl = r["shared_slots"][0]
        self.assertEqual(sl["minutes"], 180)
        self.assertTrue(sl["local"]["Europe/London"].startswith("2026-06-10 14:00 to 2026-06-10 17:00"))
        # Sydney and London never share 9-5
        self.assertEqual(tz.meeting_overlap(["Europe/London", "Australia/Sydney"], "2026-06-10")["shared_slots"], [])
        with self.assertRaises(ValueError):
            tz.meeting_overlap(["Europe/London"], "2026-06-10")
        with self.assertRaises(ValueError):
            tz.meeting_overlap([{"zone": "UTC", "start": "25:00"}, "UTC"], "2026-06-10")

    def test_now_in_and_search(self):
        r = tz.now_in(["UTC", "Asia/Tokyo"], at="2026-01-01T00:00:00Z")
        self.assertEqual(r["times"][1]["local"], "2026-01-01 09:00:00")
        self.assertEqual(tz.search_zones("new york")["zones"], ["America/New_York"])
        self.assertEqual(tz.search_zones("zzzzqq")["count"], 0)
        with self.assertRaises(ValueError):
            tz.now_in([], at=None)
        with self.assertRaises(ValueError):
            tz.now_in(["UTC"], at="2026-01-01T00:00")

    def test_protocol(self):
        out = rpc("time_zones.py", [call("convert", {"time": "2026-06-10T12:00", "from_zone": "Europe/London", "to_zone": "UTC"}),
                                    call("convert", {"time": "bad", "from_zone": "UTC", "to_zone": "UTC"}),
                                    {"method": "tools/list"}])
        self.assertEqual(data(out[2])["to"]["local"], "2026-06-10 11:00:00")
        self.assertTrue(is_error(out[3]))
        self.assertEqual(len(out[4]["result"]["tools"]), 5)


if __name__ == "__main__":
    unittest.main()
