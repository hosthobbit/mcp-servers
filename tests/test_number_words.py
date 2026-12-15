import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "servers"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import number_words as N
from helpers import rpc, call, data, is_error

w = lambda x, **kw: N.to_words(x, **kw)["words"]


class NumberWords(unittest.TestCase):
    def test_to_words_british(self):
        cases = {0: "zero", 7: "seven", 13: "thirteen", 21: "twenty-one", 100: "one hundred", 101: "one hundred and one",
                 110: "one hundred and ten", 999: "nine hundred and ninety-nine", 1000: "one thousand", 1001: "one thousand and one",
                 1100: "one thousand one hundred", 1234: "one thousand two hundred and thirty-four", 20000: "twenty thousand",
                 100005: "one hundred thousand and five", 1000000: "one million", 2000050: "two million and fifty",
                 1234567: "one million two hundred and thirty-four thousand five hundred and sixty-seven",
                 10 ** 9: "one billion", 10 ** 12 + 1: "one trillion and one", -42: "minus forty-two"}
        for n, exp in cases.items():
            self.assertEqual(w(n), exp, n)
        self.assertEqual(w("1000000000000000000000000000000000"), "one decillion")
        self.assertEqual(w("3.14"), "three point one four")
        self.assertEqual(w("-0.5"), "minus zero point five")
        self.assertEqual(w("2.50"), "two point five")
        self.assertEqual(w(1e3), "one thousand")

    def test_cheque(self):
        c = lambda x, **k: N.to_words(x, cheque=True, **k)["words"]
        self.assertEqual(c("105.50"), "One hundred and five pounds and fifty pence only")
        self.assertEqual(c(1), "One pound only")
        self.assertEqual(c("0.01"), "One penny only")
        self.assertEqual(c("0.50"), "Fifty pence only")
        self.assertEqual(c("1234.56"), "One thousand two hundred and thirty-four pounds and fifty-six pence only")
        self.assertEqual(c(0), "Zero pounds only")
        self.assertEqual(c("1.01"), "One pound and one penny only")
        self.assertEqual(c("2.25", currency="USD"), "Two dollars and twenty-five cents only")
        for bad in ["-5", "1.005", "abc"]:
            with self.assertRaises(ValueError):
                N.to_words(bad, cheque=True)
        with self.assertRaises(ValueError):
            N.to_words(1, cheque=True, currency="JPY")

    def test_to_words_bad(self):
        for bad in ["abc", "1,000", True, None, "10" + "0" * 40, "NaN", "1e500"]:
            with self.assertRaises(ValueError, msg=str(bad)):
                N.to_words(bad)

    def test_from_words(self):
        f = lambda t: N.from_words(t)["value"]
        self.assertEqual(f("one hundred and five"), "105")
        self.assertEqual(f("Twenty-One"), "21")
        self.assertEqual(f("minus one thousand and one"), "-1001")
        self.assertEqual(f("a hundred"), "100")
        self.assertEqual(f("twelve hundred"), "1200")
        self.assertEqual(f("two million, three hundred thousand"), "2300000")
        self.assertEqual(f("three point one four"), "3.14")
        self.assertEqual(f("zero"), "0")
        self.assertEqual(f("point five"), "0.5")
        for n in [0, 5, 19, 20, 99, 101, 1000, 1001, 123456, 1234567890, 10 ** 15 + 7, 98765432100]:
            self.assertEqual(f(w(n)), str(n))
        for bad in ["", "one two", "thousand", "one thousand one million", "five hundred hundred", "and five", "twenty ten", "banana",
                    "one point", "one point x", "hundred", "one thousand thousand", "five and", "twenty zero"]:
            with self.assertRaises(ValueError, msg=bad):
                N.from_words(bad)

    def test_roman(self):
        for n, r in {1: "I", 4: "IV", 9: "IX", 14: "XIV", 40: "XL", 90: "XC", 400: "CD", 1994: "MCMXCIV", 2026: "MMXXVI", 3999: "MMMCMXCIX"}.items():
            self.assertEqual(N.to_roman(n)["roman"], r)
            self.assertEqual(N.from_roman(r)["number"], n)
        for n in range(1, 4000, 7):
            self.assertEqual(N.from_roman(N.to_roman(n)["roman"])["number"], n)
        self.assertEqual(N.from_roman("mcmxciv")["number"], 1994)
        for bad in ["IIII", "VX", "IC", "MMMM", "", "ABC", "IVI", "XXXX"]:
            with self.assertRaises(ValueError, msg=bad):
                N.from_roman(bad)
        for bad in [0, 4000, -1, "x", 2.5]:
            with self.assertRaises(ValueError):
                N.to_roman(bad)

    def test_ordinal(self):
        exp = {0: ("0th", "zeroth"), 1: ("1st", "first"), 2: ("2nd", "second"), 3: ("3rd", "third"), 4: ("4th", "fourth"), 11: ("11th", "eleventh"),
               12: ("12th", "twelfth"), 13: ("13th", "thirteenth"), 21: ("21st", "twenty-first"), 22: ("22nd", "twenty-second"),
               20: ("20th", "twentieth"), 40: ("40th", "fortieth"), 101: ("101st", "one hundred and first"), 111: ("111th", "one hundred and eleventh"),
               1000: ("1000th", "one thousandth"), 5: ("5th", "fifth"), 8: ("8th", "eighth"), 9: ("9th", "ninth"), 100: ("100th", "one hundredth")}
        for n, (a, b) in exp.items():
            r = N.ordinal(n)
            self.assertEqual((r["ordinal"], r["words"]), (a, b), n)
        with self.assertRaises(ValueError):
            N.ordinal(-1)

    def test_format_number(self):
        f = lambda *a, **k: N.format_number(*a, **k)["formatted"]
        self.assertEqual(f(1234567.891, decimals=2), "1,234,567.89")
        self.assertEqual(f("1234567.891", grouping="indian", decimals=1), "12,34,567.9")
        self.assertEqual(f(1234567, grouping="indian"), "12,34,567")
        self.assertEqual(f(999, grouping="indian"), "999")
        self.assertEqual(f("2.675", decimals=2), "2.68")
        self.assertEqual(f("2.665", decimals=2, rounding="half_even"), "2.66")
        self.assertEqual(f(-1234.5, decimals=2), "-1,234.50")
        self.assertEqual(f(-0.001, decimals=2), "0.00")
        self.assertEqual(f(1234.5, group_separator=".", decimal_separator=",", decimals=2), "1.234,50")
        self.assertEqual(f(1234567, grouping="none"), "1234567")
        self.assertEqual(f("1E+3"), "1,000")
        self.assertEqual(f(0.1 + 0.2, decimals=2), "0.30")
        with self.assertRaises(ValueError):
            f("1,234")
        with self.assertRaises(ValueError):
            f(1, group_separator=".", decimal_separator=".")
        with self.assertRaises(ValueError):
            f(1, decimals=-1)

    def test_convert_base(self):
        c = lambda v, a, b: N.convert_base(v, a, b)["result"]
        self.assertEqual(c("255", 10, 16), "ff")
        self.assertEqual(c("FF", 16, 2), "11111111")
        self.assertEqual(c("0xff", 16, 10), "255")
        self.assertEqual(c("-101", 2, 10), "-5")
        self.assertEqual(c("0", 10, 2), "0")
        self.assertEqual(c("zz", 36, 10), "1295")
        self.assertEqual(c("1" + "0" * 70, 10, 10), "1" + "0" * 70)
        for bad in [("12", 2, 10), ("g", 16, 10), ("", 10, 2), ("1", 1, 10), ("1", 10, 37), ("1" * 2001, 10, 2), ("1.5", 10, 2)]:
            with self.assertRaises(ValueError, msg=str(bad)):
                N.convert_base(*bad)

    def test_primes_and_factors(self):
        known = [2, 3, 5, 97, 7919, 2 ** 31 - 1, 2 ** 61 - 1, 18446744073709551557]  # last = largest prime below 2^64
        for p in known:
            self.assertTrue(N.is_prime(p)["is_prime"], p)
        for c in [0, 1, 4, 91, 561, 1105, 3215031751, 3825123056546413051, 2 ** 31 * 3, 18446744073709551615]:  # Carmichael and strong pseudoprimes
            self.assertFalse(N.is_prime(c)["is_prime"], c)
        self.assertFalse(N.is_prime(-7)["is_prime"])
        with self.assertRaises(ValueError):
            N.is_prime(2 ** 64)
        self.assertEqual(N.prime_factors(360)["product"], "2^3 x 3^2 x 5")
        self.assertEqual(N.prime_factors(97)["is_prime"], True)
        r = N.prime_factors(18446744073709551615)  # 3 x 5 x 17 x 257 x 641 x 65537 x 6700417
        self.assertEqual([f["prime"] for f in r["factors"]], [3, 5, 17, 257, 641, 65537, 6700417])
        big = 4294967291 * 4294967279  # two 32-bit primes
        self.assertEqual([f["prime"] for f in N.prime_factors(big)["factors"]], [4294967279, 4294967291])
        self.assertEqual(N.prime_factors(1000003 ** 2)["factors"], [{"prime": 1000003, "exponent": 2}])
        for bad in [1, 0, -5, 2 ** 64, "x"]:
            with self.assertRaises(ValueError):
                N.prime_factors(bad)

    def test_gcd_lcm(self):
        r = N.gcd_lcm([12, 18])
        self.assertEqual((r["gcd"], r["lcm"], r["coprime"]), (6, 36, False))
        r = N.gcd_lcm([4, 6, 10])
        self.assertEqual((r["gcd"], r["lcm"]), (2, 60))
        self.assertEqual(N.gcd_lcm([-12, 18])["gcd"], 6)
        self.assertEqual(N.gcd_lcm([0, 5])["lcm"], 0)
        self.assertTrue(N.gcd_lcm([7, 13])["coprime"])
        for bad in [[5], [], "12", [1, 2.5], [1, 10 ** 40]]:
            with self.assertRaises(ValueError):
                N.gcd_lcm(bad)

    def test_protocol(self):
        out = rpc("number_words.py", [call("to_words", {"number": 1001}), call("to_words", {"number": "x"}),
                                      call("from_roman", {"roman": "MCMXCIV"}), call("is_prime", {"number": "18446744073709551557"}), {"method": "tools/list"}])
        self.assertEqual(data(out[2])["words"], "one thousand and one")
        self.assertTrue(is_error(out[3]))
        self.assertEqual(data(out[4])["number"], 1994)
        self.assertTrue(data(out[5])["is_prime"])
        self.assertEqual(len(out[6]["result"]["tools"]), 10)


if __name__ == "__main__":
    unittest.main()
