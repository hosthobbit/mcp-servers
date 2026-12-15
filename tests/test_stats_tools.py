import math, os, statistics, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "servers"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import stats_tools as S
from helpers import rpc, call, data, is_error

D = [2, 4, 4, 4, 5, 5, 7, 9]
T10 = list(range(1, 11))


class Stats(unittest.TestCase):
    def test_describe_sample_vs_population(self):
        p = S.describe(D, "population")
        self.assertEqual((p["mean"], p["median"], p["variance"], p["stdev"], p["modes"]), (5, 4.5, 4, 2, [4]))
        sm = S.describe(D)  # default sample
        self.assertEqual(sm["kind"], "sample")
        self.assertAlmostEqual(sm["variance"], 32 / 7)
        self.assertAlmostEqual(sm["stdev"], math.sqrt(32 / 7))
        self.assertAlmostEqual(sm["standard_error_of_mean"], math.sqrt(32 / 7) / math.sqrt(8))
        self.assertEqual(sm["denominator"], 7)
        self.assertEqual((sm["min"], sm["max"], sm["range"], sm["sum"]), (2, 9, 7, 40))

    def test_describe_edges(self):
        one = S.describe([5])
        self.assertIsNone(one["stdev"]); self.assertEqual(one["mean"], 5)
        self.assertEqual(S.describe([5], "population")["stdev"], 0)
        self.assertEqual(S.describe([1, 2, 3])["modes"], [])
        self.assertEqual(S.describe([1, 1, 2, 2])["modes"], [1, 2])
        self.assertAlmostEqual(S.describe([0.1, 0.2, 0.3])["mean"], 0.2)

    def test_percentile_methods(self):
        g = lambda p, m: S.percentile(T10, p, m)["percentiles"][0]["value"]
        self.assertEqual(g(25, "inclusive"), 3.25)
        self.assertEqual(g(50, "inclusive"), 5.5)
        self.assertEqual(g(75, "inclusive"), 7.75)
        self.assertEqual(g(25, "exclusive"), 2.75)
        self.assertEqual(g(25, "nearest_rank"), 3)
        self.assertEqual((g(0, "inclusive"), g(100, "inclusive")), (1, 10))
        self.assertEqual(S.percentile(T10, [10, 90])["percentiles"][1]["value"], 9.1)
        self.assertEqual(g(25, "inclusive"), statistics.quantiles(T10, n=4, method="inclusive")[0])
        self.assertEqual(g(25, "exclusive"), statistics.quantiles(T10, n=4, method="exclusive")[0])
        with self.assertRaises(ValueError):
            S.percentile(T10, 101)
        with self.assertRaises(ValueError):
            S.percentile([1, 2, 3], 1, "exclusive")
        with self.assertRaises(ValueError):
            S.percentile(T10, 50, "weird")

    def test_quartiles_outliers(self):
        r = S.quartiles(T10[:9] + [100])
        self.assertEqual((r["q1"], r["median"], r["q3"], r["iqr"]), (3.25, 5.5, 7.75, 4.5))
        self.assertEqual((r["lower_fence"], r["upper_fence"]), (-3.5, 14.5))
        self.assertEqual(r["outliers"], [100])
        self.assertEqual(S.quartiles(T10)["outlier_count"], 0)

    def test_correlation(self):
        x, y = [1, 2, 3, 4, 5], [2, 4, 5, 4, 5]
        self.assertAlmostEqual(S.correlation(x, y)["r"], 6 / math.sqrt(60), places=9)
        self.assertEqual(S.correlation([1, 2, 3, 4, 5], [1, 4, 9, 16, 25], "spearman")["r"], 1)
        self.assertLess(S.correlation([1, 2, 3, 4, 5], [1, 4, 9, 16, 25])["r"], 1)
        self.assertEqual(S.correlation([1, 2, 3], [3, 2, 1])["r"], -1)
        self.assertAlmostEqual(S.correlation([1, 2, 3, 4], [1, 1, 2, 2], "spearman")["r"], 4 / math.sqrt(20), places=9)  # tied ranks
        for bad in [([1, 2, 3], [1, 2]), ([1, 1, 1], [1, 2, 3]), ([1], [1]), ([1, "a"], [1, 2])]:
            with self.assertRaises(ValueError):
                S.correlation(*bad)

    def test_regression(self):
        r = S.linear_regression([1, 2, 3, 4, 5], [2, 4, 5, 4, 5], predict=[6, 3])
        self.assertAlmostEqual(r["slope"], 0.6); self.assertAlmostEqual(r["intercept"], 2.2)
        self.assertAlmostEqual(r["r_squared"], 0.6)
        self.assertAlmostEqual(r["predictions"][0]["y"], 5.8); self.assertTrue(r["predictions"][0]["extrapolated"])
        self.assertFalse(r["predictions"][1]["extrapolated"])
        self.assertAlmostEqual(r["residual_standard_error"], math.sqrt(2.4 / 3))  # SSE = 2.4
        with self.assertRaises(ValueError):
            S.linear_regression([2, 2, 2], [1, 2, 3])

    def test_moving_average(self):
        self.assertEqual(S.moving_average([1, 2, 3, 4, 5], 3)["values"], [2, 3, 4])
        self.assertEqual(S.moving_average([10, 20, 30], kind="exponential", alpha=0.5)["values"], [10, 15, 22.5])
        self.assertEqual(S.moving_average(list(range(1000)), 1)["truncated"], True)
        for kw in [{"window": 0}, {"window": 9}, {"kind": "x"}]:
            with self.assertRaises(ValueError):
                S.moving_average([1, 2, 3], **kw)
        with self.assertRaises(ValueError):
            S.moving_average([1, 2], kind="exponential", alpha=0)

    def test_zscore(self):
        d = [1, 2, 3, 4, 100]
        w = S.zscore_outliers(d)  # n=5: max possible z is 1.79, so nothing can be flagged at 3
        self.assertEqual(w["outlier_count"], 0); self.assertIn("warning", w)
        p = S.zscore_outliers(d, 1.9, "population")
        self.assertEqual([o["index"] for o in p["outliers"]], [4])
        self.assertAlmostEqual(p["outliers"][0]["z"], 78 / math.sqrt(1522), places=6)
        big = [10] * 30 + [10.5] * 30 + [50]
        self.assertEqual([o["value"] for o in S.zscore_outliers(big)["outliers"]], [50])
        with self.assertRaises(ValueError):
            S.zscore_outliers([3, 3, 3])
        with self.assertRaises(ValueError):
            S.zscore_outliers([1, 2, 3], kind="census")

    def test_histogram_and_frequency(self):
        h = S.histogram([1, 2, 2, 3, 3, 3, 4, 4, 4, 4], bins=4)
        self.assertEqual([b["count"] for b in h["bins"]], [1, 2, 3, 4])
        self.assertEqual([b["from"] for b in h["bins"]], [1, 1.75, 2.5, 3.25])
        e = S.histogram([0, 4, 5, 9, 10, 11], edges=[0, 5, 10])
        self.assertEqual(([b["count"] for b in e["bins"]], e["outside_edges"]), ([2, 3], 1))
        self.assertEqual(S.histogram([7, 7], bins=3)["bins"][0]["count"], 2)
        with self.assertRaises(ValueError):
            S.histogram([1, 2], bins=0)
        with self.assertRaises(ValueError):
            S.histogram([1, 2], edges=[5, 1])
        f = S.frequency_table(["a", "b", "a", "A", " a"], ignore_case=True, strip=True)
        self.assertEqual((f["table"][0]["value"], f["table"][0]["count"], f["table"][0]["percent"], f["distinct"]), ("a", 4, 80.0, 2))
        self.assertEqual(S.frequency_table([1, 1, 2, 3])["table"][-1]["cumulative_percent"], 100.0)
        with self.assertRaises(ValueError):
            S.frequency_table([])
        with self.assertRaises(ValueError):
            S.frequency_table([[1]])

    def test_bad_data(self):
        for bad in [[], [1, None], [1, True], [1, float("nan")], "12", [1, "2"], [float("inf")], [10 ** 400]]:
            with self.assertRaises(ValueError, msg=str(bad)):
                S.describe(bad)

    def test_protocol(self):
        out = rpc("stats_tools.py", [call("describe", {"data": D, "kind": "population"}), call("describe", {"data": []}),
                                     call("correlation", {"x": [1, 2, 3], "y": [2, 4, 6]}), {"method": "tools/list"}])
        self.assertEqual(data(out[2])["stdev"], 2)
        self.assertTrue(is_error(out[3]))
        self.assertEqual(data(out[4])["r"], 1)
        self.assertEqual(len(out[5]["result"]["tools"]), 9)


if __name__ == "__main__":
    unittest.main()
