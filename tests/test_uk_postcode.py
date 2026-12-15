import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "servers"))
sys.path.insert(0, os.path.dirname(__file__))
import uk_postcode as m
from helpers import rpc, call, data, is_error

FIXTURE = {"status": 200, "result": {"postcode": "EX1 1AA", "quality": 1, "country": "England", "region": "South West", "admin_district": "Exeter",
                                     "latitude": 50.7, "longitude": -3.5, "eastings": 1, "northings": 2, "codes": {"x": 1}, "outcode": "EX1", "incode": "1AA"}}


class Postcode(unittest.TestCase):
    def test_normalise_variants(self):
        for raw in ("sw1a1aa", " SW1A  1AA ", "sw1a-1aa", "Sw1A 1aA"):
            self.assertEqual(m.describe(raw)["formatted"], "SW1A 1AA")
        d = m.describe("m11ae")
        self.assertEqual((d["outward"], d["inward"], d["area"], d["sector"], d["unit"]), ("M1", "1AE", "M", "M1 1", "M1 1AE"))

    def test_format_valid_shapes(self):
        for ok in ("A1 1AA", "A12 3BD", "AB1 2DE", "AB12 3DE", "A1A 1AA", "EC1A 1BB", "GIR 0AA", "CR2 6XH", "DN55 1PT"):
            self.assertTrue(m.describe(ok)["format_valid"], ok)
        for bad in ("QA1 1AA", "A1 1CA", "AA1A 1IA", "11AAA", "AAA 1AA", "SW1A 11A", "ZZ99 9ZZ"):
            self.assertFalse(m.describe(bad)["format_valid"], bad)

    def test_split_area(self):
        s = m.split("ec1a 1bb")
        self.assertEqual((s["outward"], s["area"], s["district"]), ("EC1A", "EC", "EC1A"))

    def test_bad_input(self):
        for bad in ("", "AB", "!!!!!!", "TOOLONGPOSTCODE1", 123, None, "SW1A 1AA; DROP"):
            with self.assertRaises(ValueError, msg=repr(bad)):
                m.normalise(bad)
        for fn, a in [(m.pcoord, (91, "latitude", -90, 90)), (m.pcoord, (True, "latitude", -90, 90)), (m.pint, (0, "limit", 1, 20, 5)), (m.pint, (2.5, "limit", 1, 20, 5))]:
            with self.assertRaises(ValueError):
                fn(*a)
        self.assertEqual(m.pint(None, "limit", 1, 20, 5), 5)

    def test_parse_fixture(self):
        r = m.parse_response(FIXTURE)
        slim = m.slim(r)
        self.assertEqual(slim["admin_district"], "Exeter")
        self.assertNotIn("codes", slim); self.assertNotIn("eastings", slim)
        self.assertEqual(m.parse_response({"status": 200, "result": None}), None)
        with self.assertRaises(ValueError):
            m.parse_response({"error": "x"})

    def test_protocol_offline_tools(self):
        out = rpc("uk_postcode.py", [call("normalise", {"postcode": "sw1a1aa"}), call("split", {"postcode": "ex1 1aa"}), call("normalise", {"postcode": "??"}),
                                     call("reverse_geocode", {"latitude": 99, "longitude": 0}), call("nearest", {"postcode": "EX1 1AA", "limit": 500})])
        self.assertEqual(data(out[2])["formatted"], "SW1A 1AA")
        self.assertEqual(data(out[3])["inward"], "1AA")
        self.assertTrue(all(is_error(out[i]) for i in (4, 5, 6)))


if __name__ == "__main__":
    unittest.main()
