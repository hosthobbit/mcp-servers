import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "servers"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import unit_convert as U
from helpers import rpc, call, data, is_error


class UnitConvert(unittest.TestCase):
    def c(self, v, a, b, **kw):
        return U.convert(v, a, b, **kw)

    def test_length_mass_exact(self):
        self.assertEqual(self.c(1, "mi", "km")["exact"], "1.609344")
        self.assertEqual(self.c(1, "in", "mm")["exact"], "25.4")
        self.assertEqual(self.c(1, "lb", "kg")["exact"], "0.45359237")
        self.assertEqual(self.c(1, "st", "lb")["exact"], "14")
        self.assertEqual(self.c(1, "uk_ton", "lb")["exact"], "2240")
        self.assertEqual(self.c(1, "nmi", "m")["exact"], "1852")
        self.assertEqual(self.c("1/3", "ft", "in")["exact"], "4")
        self.assertEqual(self.c(1, "oz", "g")["result"], "28.349523125")

    def test_gallons_are_explicit(self):
        self.assertEqual(self.c(1, "us_gal", "l")["exact"], "3.785411784")
        self.assertEqual(self.c(1, "uk_gal", "l")["exact"], "4.54609")
        self.assertEqual(self.c(1, "uk_gal", "us_gal", precision=6)["result"], "1.20095")
        self.assertEqual(self.c(1, "uk_pt", "ml")["exact"], "568.26125")
        self.assertEqual(self.c(1, "us_pt", "us_fl_oz")["exact"], "16")
        self.assertEqual(self.c(1, "uk_pt", "uk_fl_oz")["exact"], "20")
        with self.assertRaises(ValueError) as cm:
            self.c(1, "gal", "l")
        self.assertIn("us_gal", str(cm.exception))
        with self.assertRaises(ValueError):
            self.c(1, "pint", "l")

    def test_temperature(self):
        self.assertEqual(self.c(100, "C", "F")["exact"], "212")
        self.assertEqual(self.c(-40, "F", "C")["exact"], "-40")
        self.assertEqual(self.c(0, "K", "C")["exact"], "-273.15")
        self.assertEqual(self.c(98.6, "F", "C")["exact"], "37")
        self.assertEqual(self.c(0, "C", "K")["exact"], "273.15")
        self.assertEqual(self.c(32, "F", "R")["exact"], "491.67")
        with self.assertRaises(ValueError):
            self.c(-300, "C", "K")
        with self.assertRaises(ValueError):
            self.c(-1, "K", "C")

    def test_data_decimal_vs_binary(self):
        self.assertEqual(self.c(1, "GiB", "MB")["exact"], "1073.741824")
        self.assertEqual(self.c(1, "GB", "GiB", precision=6)["result"], "0.931323")
        self.assertEqual(self.c(1, "MB", "Mbit")["exact"], "8")
        self.assertEqual(self.c(100, "Mbit", "MB")["exact"], "12.5")
        with self.assertRaises(ValueError):
            self.c(1, "mb", "B")  # case-sensitive: megabyte or megabit?

    def test_other_categories(self):
        self.assertEqual(self.c(60, "mph", "km/h")["exact"], "96.56064")
        self.assertEqual(self.c(36, "km/h", "m/s")["exact"], "10")
        self.assertEqual(self.c(1, "acre", "m2")["exact"], "4046.8564224")
        self.assertEqual(self.c(1, "ha", "acre", precision=6)["result"], "2.47105")
        self.assertEqual(self.c(1, "kWh", "MJ")["exact"], "3.6")
        self.assertEqual(self.c(1, "kcal", "kJ")["exact"], "4.184")
        self.assertEqual(self.c(1, "atm", "Pa")["exact"], "101325")
        self.assertEqual(self.c(14.7, "psi", "kPa", precision=6)["result"], "101.353")
        self.assertEqual(self.c(1, "year", "day")["exact"], "365.25")
        self.assertEqual(self.c(90, "min", "h")["exact"], "1.5")
        self.assertEqual(self.c(1, "eV", "J")["result"], "1.602176634E-19")

    def test_non_terminating_has_no_exact(self):
        r = self.c(1, "ft", "mi", precision=5)
        self.assertEqual(r["result"], "0.00018939")
        self.assertIsNone(r["exact"])
        self.assertEqual(self.c(1, "cm", "in", precision=3)["result"], "0.394")

    def test_bad_input(self):
        for args in [(1, "m", "kg"), ("abc", "m", "km"), (True, "m", "km"), (float("nan"), "m", "km"), (1, "furlongs2", "m"), (1, "", "m"), ("1e999", "m", "km"), ("1/0", "m", "km")]:
            with self.assertRaises(ValueError, msg=str(args)):
                U.convert(*args)
        with self.assertRaises(ValueError):
            U.convert(1, "m", "km", precision=0)
        with self.assertRaises(ValueError):
            U.list_units("flavour")

    def test_list_and_explain(self):
        self.assertIn("temperature", U.list_units()["categories"])
        vol = U.list_units("volume")
        self.assertTrue(any(u["unit"] == "uk_gal" and "4.54609" in u["note"] for u in vol["units"]))
        e = U.explain_conversion(98.6, "F", "C")
        self.assertEqual(e["result"], "37")
        self.assertTrue(any("459.67" in st for st in e["steps"]))
        e = U.explain_conversion(2, "mi", "km")
        self.assertEqual(e["result"], "3.218688")

    def test_protocol(self):
        out = rpc("unit_convert.py", [call("convert", {"value": 5, "from_unit": "km", "to_unit": "mi", "precision": 5}),
                                      call("convert", {"value": 1, "from_unit": "gal", "to_unit": "l"}), {"method": "tools/list"}])
        self.assertEqual(data(out[2])["result"], "3.1069")
        self.assertTrue(is_error(out[3]))
        self.assertEqual(len(out[4]["result"]["tools"]), 3)


if __name__ == "__main__":
    unittest.main()
