import math, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "servers"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import calc_safe as C
from helpers import rpc, call, data, is_error


class CalcSafe(unittest.TestCase):
    def ev(self, x, **kw):
        return C.evaluate(x, **kw)["result"]

    def test_arithmetic_and_precedence(self):
        self.assertEqual(self.ev("2 + 3 * 4"), 14)
        self.assertEqual(self.ev("(2 + 3) * 4"), 20)
        self.assertEqual(self.ev("2 ** 3 ** 2"), 512)       # right-associative
        self.assertEqual(self.ev("-2 ** 2"), -4)
        self.assertEqual(self.ev("7 // 2"), 3)
        self.assertEqual(self.ev("-7 // 2"), -4)
        self.assertEqual(self.ev("-7 % 3"), 2)
        self.assertEqual(self.ev("10 / 4"), 2.5)
        self.assertEqual(self.ev("2 ** -2"), 0.25)
        self.assertEqual(self.ev("2 ** 100"), str(2 ** 100))   # exact big int returned as text

    def test_functions_and_constants(self):
        self.assertAlmostEqual(self.ev("sqrt(2)"), math.sqrt(2))
        self.assertAlmostEqual(self.ev("sin(pi / 2)"), 1.0)
        self.assertAlmostEqual(self.ev("ln(e)"), 1.0)
        self.assertAlmostEqual(self.ev("log(1000)"), 3.0)
        self.assertAlmostEqual(self.ev("log(8, 2)"), 3.0)
        self.assertAlmostEqual(self.ev("exp(1)"), math.e)
        self.assertEqual(self.ev("abs(-3.5)"), 3.5)
        self.assertEqual(self.ev("round(2.5)"), 2)           # half-even
        self.assertEqual(self.ev("round(3.14159, 2)"), 3.14)
        self.assertEqual(self.ev("min(4, 2, 9) + max(1, 7)"), 9)

    def test_variables(self):
        self.assertAlmostEqual(self.ev("pi * r ** 2", variables={"r": 2}), math.pi * 4)
        self.assertEqual(self.ev("a + b", variables={"a": 1, "b": "2"}), 3)
        with self.assertRaises(ValueError):
            C.evaluate("x + 1")                                  # unknown name
        with self.assertRaises(ValueError):
            C.evaluate("1", variables={"pi": 3})                 # reserved
        with self.assertRaises(ValueError):
            C.evaluate("1", variables={"a b": 3})
        with self.assertRaises(ValueError):
            C.evaluate("a", variables={"a": "hello"})

    def test_decimal_mode(self):
        self.assertEqual(self.ev("0.1 + 0.2", mode="decimal"), "0.3")
        self.assertNotEqual(self.ev("0.1 + 0.2"), 0.3)
        self.assertEqual(self.ev("1 / 3", mode="decimal", precision=10), "0.3333333333")
        self.assertEqual(self.ev("19.99 * 3", mode="decimal"), "59.97")
        self.assertEqual(self.ev("sqrt(2)", mode="decimal", precision=20), "1.4142135623730950488")
        self.assertEqual(self.ev("round(2.675, 2)", mode="decimal"), "2.68")  # half-even on exact 2.675 -> 2.68
        self.assertEqual(self.ev("-7 % 3", mode="decimal"), "2")
        self.assertEqual(self.ev("-7 // 2", mode="decimal"), "-4")
        self.assertEqual(self.ev("pi", mode="decimal", precision=10), "3.141592654")
        with self.assertRaises(ValueError):
            C.evaluate("sin(1)", mode="decimal")
        with self.assertRaises(ValueError):
            C.evaluate("1", mode="exact")
        with self.assertRaises(ValueError):
            C.evaluate("1", mode="decimal", precision=0)

    def test_rejects_unsafe_syntax(self):
        for bad in ["__import__('os')", "().__class__", "abs.__call__(1)", "'a' * 3", "[1, 2]", "1 if 1 else 2", "x := 3", "lambda: 1", "1 < 2",
                    "print(1)", "open('f')", "(lambda x: x)(1)", "2 ^ 3", "True + 1", "1j", "pi.real", "sqrt(x=4)", "max(*[1])", "1; 2", "", "   "]:
            with self.assertRaises(ValueError, msg=bad):
                C.evaluate(bad)

    def test_math_errors(self):
        for bad in ["1 / 0", "1 // 0", "5 % 0", "sqrt(-1)", "ln(0)", "(-8) ** 0.5", "0 ** -1", "exp(1000)", "log(5, 1)", "sqrt()", "round(1,2,3)", "1e999"]:
            with self.assertRaises(ValueError, msg=bad):
                C.evaluate(bad)

    def test_dos_limits(self):
        for bad in ["9 ** 9 ** 9", "10 ** 100000", "2 ** 30000", "(" * 500 + "1" + ")" * 500, "1+" * 400 + "1", "9" * 2000,
                    "(" + "9" * 5000 + ")"]:
            with self.assertRaises(ValueError, msg=bad[:30]):
                C.evaluate(bad)
        with self.assertRaises(ValueError):
            C.evaluate("999999999999 ** 9999")
        with self.assertRaises(ValueError):
            C.evaluate("10 ** 5000000", mode="decimal")
        big = "((" * 90 + "1" + "))" * 90
        self.assertEqual(C.evaluate(big)["result"], 1)

    def test_evaluate_many(self):
        r = C.evaluate_many(["1+1", "1/0", "x*2", "sqrt(16)"], variables={"x": 4})
        self.assertEqual([x.get("result") for x in r["results"]], [2, None, 8, 4.0])
        self.assertEqual(r["errors"], 1)
        self.assertIn("division by zero", r["results"][1]["error"])
        with self.assertRaises(ValueError):
            C.evaluate_many([])
        with self.assertRaises(ValueError):
            C.evaluate_many(["1"] * 101)

    def test_protocol(self):
        out = rpc("calc_safe.py", [call("evaluate", {"expression": "2*(3+4)"}), call("evaluate", {"expression": "__import__('os')"}),
                                   call("evaluate_many", {"expressions": ["1/8"], "mode": "decimal"}), {"method": "tools/list"}])
        self.assertEqual(data(out[2])["result"], 14)
        self.assertTrue(is_error(out[3]))
        self.assertEqual(data(out[4])["results"][0]["result"], "0.125")
        self.assertEqual(len(out[5]["result"]["tools"]), 2)


class VariablesTypeTests(unittest.TestCase):
    def test_non_object_variables_gets_a_clear_error(self):
        import calc_safe
        res = calc_safe.s.call("evaluate", {"expression": "1+1", "variables": "x"})
        self.assertTrue(res["isError"])
        self.assertIn("variables must be an object", res["content"][0]["text"])


if __name__ == "__main__":
    unittest.main()
