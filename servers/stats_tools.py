#!/usr/bin/env python3
"""MCP server: descriptive statistics, percentiles, correlation, regression, moving averages, outliers, histograms (stdlib statistics)."""
import bisect, math, os, statistics, sys
from collections import Counter
from fractions import Fraction
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server

# Limits: descriptive only. No p-values, confidence intervals, significance tests or distribution fitting. Up to 50,000 numbers per call.
# 'kind' is "sample" (divide by n-1, the default when your data is a subset of a larger group) or "population" (divide by n, you have
# everyone); it is echoed in every result that depends on it. Numbers are rounded to 12 significant digits to hide float noise.
# Percentile methods: inclusive = linear interpolation, rank (n-1)p (Excel PERCENTILE.INC / numpy default); exclusive = rank p(n+1)-1
# (Excel PERCENTILE.EXC); nearest_rank = ceil(p*n)th smallest value.
s = Server("stats-tools", "0.1.0")
MAX_N, MAX_OUT = 50000, 500


def clean(x):
    if isinstance(x, float):
        return float("%.12g" % x)
    return x


def nums(data, label="data", min_n=1):
    if not isinstance(data, list):
        raise ValueError(f"{label} must be a list of numbers")
    if len(data) > MAX_N:
        raise ValueError(f"{label} has more than {MAX_N} values")
    out = []
    for i, v in enumerate(data):
        if isinstance(v, bool) or not isinstance(v, (int, float)) or (isinstance(v, float) and not math.isfinite(v)):
            raise ValueError(f"{label}[{i}] is not a finite number: {v!r}")
        if isinstance(v, int) and abs(v) > 10 ** 300:
            raise ValueError(f"{label}[{i}] is too large")
        out.append(v)
    if len(out) < min_n:
        raise ValueError(f"{label} needs at least {min_n} value(s), got {len(out)}")
    return out


def kind_of(kind):
    if kind not in ("sample", "population"):
        raise ValueError("kind must be 'sample' (divide by n-1) or 'population' (divide by n)")
    return kind


def pct(sorted_x, p, method="inclusive"):
    n = len(sorted_x)
    if isinstance(p, bool) or not isinstance(p, (int, float)) or not 0 <= p <= 100:
        raise ValueError("percentile must be between 0 and 100")
    q = Fraction(p).limit_denominator(10 ** 9) / 100
    if method == "nearest_rank":
        return sorted_x[max(math.ceil(q * n), 1) - 1]
    if method == "inclusive":
        pos = q * (n - 1)
    elif method == "exclusive":
        pos = q * (n + 1) - 1
        if pos < 0 or pos > n - 1:
            raise ValueError(f"percentile {p} is too extreme for exclusive method with n={n} (needs {100 / (n + 1):.4g} <= p <= {100 * n / (n + 1):.4g})")
    else:
        raise ValueError("method must be inclusive, exclusive or nearest_rank")
    lo = math.floor(pos)
    hi = min(lo + 1, n - 1)
    return float(Fraction(sorted_x[lo]) + (pos - lo) * (Fraction(sorted_x[hi]) - Fraction(sorted_x[lo])))


@s.tool("describe", "Summary statistics: n, sum, mean, median, mode(s), min, max, range, variance, standard deviation, standard error. "
        "kind is 'sample' (n-1, default) or 'population' (n).",
        {"data": {"type": "array", "items": {"type": "number"}}, "kind": {"type": "string", "enum": ["sample", "population"]}}, ["data"])
def describe(data, kind="sample"):
    x = nums(data)
    kind = kind_of(kind)
    n = len(x)
    cnt = Counter(x)
    top = max(cnt.values())
    out = {"n": n, "kind": kind, "sum": clean(math.fsum(x)), "mean": clean(float(statistics.mean(x))), "median": clean(float(statistics.median(x))),
           "modes": sorted(k for k, v in cnt.items() if v == top) if top > 1 else [], "min": min(x), "max": max(x), "range": clean(max(x) - min(x))}
    if kind == "population" or n >= 2:
        var = statistics.pvariance(x) if kind == "population" else statistics.variance(x)
        sd = math.sqrt(var)
        out.update({"variance": clean(float(var)), "stdev": clean(sd), "denominator": n if kind == "population" else n - 1})
        if kind == "sample":
            out["standard_error_of_mean"] = clean(sd / math.sqrt(n))
        out["coefficient_of_variation"] = clean(sd / abs(out["mean"])) if out["mean"] else None
    else:
        out.update({"variance": None, "stdev": None, "note": "A sample of one value has no spread; use kind='population' or add data."})
    if top == 1:
        out["note_modes"] = "No value repeats, so there is no mode."
    return out


@s.tool("percentile", "One or more percentiles (0-100) of the data. method: inclusive (default), exclusive or nearest_rank (see tool docs).",
        {"data": {"type": "array", "items": {"type": "number"}}, "p": {"type": ["number", "array"], "description": "a percentile or a list"},
         "method": {"type": "string", "enum": ["inclusive", "exclusive", "nearest_rank"]}}, ["data", "p"])
def percentile(data, p, method="inclusive"):
    x = sorted(nums(data))
    ps = p if isinstance(p, list) else [p]
    if not ps or len(ps) > 100:
        raise ValueError("give 1 to 100 percentiles")
    return {"n": len(x), "method": method, "percentiles": [{"p": q, "value": clean(pct(x, q, method))} for q in ps]}


@s.tool("quartiles", "Q1, median, Q3, IQR and Tukey fences (Q1 - k*IQR, Q3 + k*IQR, default k=1.5); lists the values outside the fences.",
        {"data": {"type": "array", "items": {"type": "number"}}, "k": {"type": "number"}, "method": {"type": "string", "enum": ["inclusive", "exclusive"]}}, ["data"])
def quartiles(data, k=1.5, method="inclusive"):
    x = sorted(nums(data, min_n=2))
    if method not in ("inclusive", "exclusive"):
        raise ValueError("method must be inclusive or exclusive")
    if isinstance(k, bool) or not isinstance(k, (int, float)) or k < 0:
        raise ValueError("k must be a non-negative number")
    q1, q2, q3 = (pct(x, p, method) for p in (25, 50, 75))
    iqr = q3 - q1
    lo, hi = q1 - k * iqr, q3 + k * iqr
    out = [v for v in x if v < lo or v > hi]
    return {"n": len(x), "method": method, "q1": clean(q1), "median": clean(q2), "q3": clean(q3), "iqr": clean(iqr), "k": k,
            "lower_fence": clean(lo), "upper_fence": clean(hi), "outlier_count": len(out), "outliers": out[:MAX_OUT]}


def ranks(v):
    order = sorted(range(len(v)), key=lambda i: v[i])
    r = [0.0] * len(v)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and v[order[j + 1]] == v[order[i]]:
            j += 1
        for t in range(i, j + 1):
            r[order[t]] = (i + j) / 2 + 1  # average rank for ties
        i = j + 1
    return r


def pair(x, y):
    a, b = nums(x, "x", 2), nums(y, "y", 2)
    if len(a) != len(b):
        raise ValueError(f"x and y must be the same length ({len(a)} vs {len(b)})")
    return a, b


@s.tool("correlation", "Correlation between two equal-length lists: Pearson (linear) or Spearman (rank, ties get average ranks). Returns r, r squared "
        "and n. No significance test; correlation is not causation.",
        {"x": {"type": "array", "items": {"type": "number"}}, "y": {"type": "array", "items": {"type": "number"}},
         "method": {"type": "string", "enum": ["pearson", "spearman"]}}, ["x", "y"])
def correlation(x, y, method="pearson"):
    a, b = pair(x, y)
    if method not in ("pearson", "spearman"):
        raise ValueError("method must be pearson or spearman")
    if method == "spearman":
        a, b = ranks(a), ranks(b)
    try:
        r = statistics.correlation(a, b)
    except statistics.StatisticsError:
        raise ValueError("correlation is undefined when x or y is constant (no variation)")
    r = max(-1.0, min(1.0, r))
    return {"method": method, "n": len(a), "r": clean(r), "r_squared": clean(r * r),
            "reading": "strong" if abs(r) >= 0.7 else "moderate" if abs(r) >= 0.4 else "weak"}


@s.tool("linear_regression", "Least-squares line y = slope*x + intercept, with r, r squared and the residual standard error (n>2). "
        "Optional predict list of x values. Extrapolating beyond your data is unreliable.",
        {"x": {"type": "array", "items": {"type": "number"}}, "y": {"type": "array", "items": {"type": "number"}},
         "predict": {"type": "array", "items": {"type": "number"}}}, ["x", "y"])
def linear_regression(x, y, predict=None):
    a, b = pair(x, y)
    try:
        lr = statistics.linear_regression(a, b)
    except statistics.StatisticsError:
        raise ValueError("regression is undefined when x is constant")
    out = {"n": len(a), "slope": clean(lr.slope), "intercept": clean(lr.intercept)}
    try:
        r = max(-1.0, min(1.0, statistics.correlation(a, b)))
        out.update({"r": clean(r), "r_squared": clean(r * r)})
    except statistics.StatisticsError:
        out.update({"r": None, "r_squared": None, "note": "y is constant, so r is undefined (the line is flat)"})
    if len(a) > 2:
        sse = math.fsum((yy - (lr.slope * xx + lr.intercept)) ** 2 for xx, yy in zip(a, b))
        out["residual_standard_error"] = clean(math.sqrt(sse / (len(a) - 2)))
    out["equation"] = f"y = {clean(lr.slope)} * x + {clean(lr.intercept)}"
    if predict is not None:
        pr = nums(predict, "predict")[:100]
        lo, hi = min(a), max(a)
        out["predictions"] = [{"x": v, "y": clean(lr.slope * v + lr.intercept), "extrapolated": v < lo or v > hi} for v in pr]
    return out


@s.tool("moving_average", "Trailing simple moving average over a window, or an exponential moving average (alpha 0-1, first value as seed). "
        "Output capped at 500 values.",
        {"data": {"type": "array", "items": {"type": "number"}}, "window": {"type": "integer"}, "kind": {"type": "string", "enum": ["simple", "exponential"]},
         "alpha": {"type": "number"}}, ["data"])
def moving_average(data, window=3, kind="simple", alpha=0.5):
    x = nums(data)
    if kind == "exponential":
        if isinstance(alpha, bool) or not isinstance(alpha, (int, float)) or not 0 < alpha <= 1:
            raise ValueError("alpha must be greater than 0 and at most 1")
        out, cur = [], None
        for v in x:
            cur = v if cur is None else alpha * v + (1 - alpha) * cur
            out.append(clean(cur))
        info = {"kind": "exponential", "alpha": alpha, "formula": "ema[i] = alpha*x[i] + (1-alpha)*ema[i-1]; ema[0] = x[0]"}
    elif kind == "simple":
        if isinstance(window, bool) or not isinstance(window, int) or not 1 <= window <= len(x):
            raise ValueError(f"window must be a whole number from 1 to {len(x)} (the data length)")
        out = [clean(float(statistics.mean(x[i - window + 1:i + 1]))) for i in range(window - 1, len(x))]
        info = {"kind": "simple", "window": window, "note": f"trailing average; first value corresponds to input position {window} (1-based)"}
    else:
        raise ValueError("kind must be simple or exponential")
    return {"n_in": len(x), "n_out": len(out), **info, "values": out[:MAX_OUT], "truncated": len(out) > MAX_OUT}


@s.tool("zscore_outliers", "Flag values whose z-score (distance from the mean in standard deviations) exceeds a threshold (default 3). "
        "kind sample/population decides the standard deviation used. Note: with few values a z of 3 is mathematically unreachable.",
        {"data": {"type": "array", "items": {"type": "number"}}, "threshold": {"type": "number"}, "kind": {"type": "string", "enum": ["sample", "population"]}}, ["data"])
def zscore_outliers(data, threshold=3.0, kind="sample"):
    x = nums(data, min_n=2)
    kind = kind_of(kind)
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or threshold <= 0:
        raise ValueError("threshold must be a positive number")
    mean = statistics.mean(x)
    sd = statistics.pstdev(x) if kind == "population" else statistics.stdev(x)
    if sd == 0:
        raise ValueError("all values are identical, so z-scores are undefined")
    n = len(x)
    maxz = (n - 1) / math.sqrt(n) if kind == "sample" else math.sqrt(n - 1)
    flagged = [{"index": i, "value": v, "z": clean(float((v - mean) / sd))} for i, v in enumerate(x) if abs((v - mean) / sd) > threshold]
    out = {"n": n, "kind": kind, "mean": clean(float(mean)), "stdev": clean(float(sd)), "threshold": threshold, "outlier_count": len(flagged),
           "outliers": flagged[:MAX_OUT], "max_possible_abs_z": clean(maxz)}
    if maxz <= threshold:
        out["warning"] = f"With n={n} no value can reach |z| > {threshold} (maximum possible is {clean(maxz)}); try a lower threshold or the quartiles tool."
    return out


@s.tool("histogram", "Bin counts. Either 'bins' equal-width bins from min to max (default 10, max 100) or explicit ascending 'edges'. "
        "Bins are [low, high) except the last, which includes its upper edge. Values outside explicit edges are counted separately.",
        {"data": {"type": "array", "items": {"type": "number"}}, "bins": {"type": "integer"}, "edges": {"type": "array", "items": {"type": "number"}}}, ["data"])
def histogram(data, bins=10, edges=None):
    x = nums(data)
    if edges is not None:
        e = nums(edges, "edges", 2)
        if any(e[i] >= e[i + 1] for i in range(len(e) - 1)) or len(e) > 101:
            raise ValueError("edges must be strictly ascending, at most 101 of them")
        counts, outside = [0] * (len(e) - 1), 0
        for v in x:
            if v < e[0] or v > e[-1]:
                outside += 1
            else:
                counts[min(bisect.bisect_right(e, v) - 1, len(e) - 2)] += 1
    else:
        if isinstance(bins, bool) or not isinstance(bins, int) or not 1 <= bins <= 100:
            raise ValueError("bins must be a whole number from 1 to 100")
        lo, hi = min(x), max(x)
        if lo == hi:
            e, counts, outside = [lo, hi], [len(x)], 0
        else:
            flo, w = Fraction(lo), (Fraction(hi) - Fraction(lo)) / bins
            e = [clean(float(flo + w * i)) for i in range(bins + 1)]
            counts, outside = [0] * bins, 0
            for v in x:
                counts[min(int((Fraction(v) - flo) / w), bins - 1)] += 1
    n_in = len(x) - outside
    rows = [{"from": e[i], "to": e[i + 1], "count": c, "percent": clean(100 * c / n_in) if n_in else 0.0,
             "closed_right": i == len(counts) - 1} for i, c in enumerate(counts)]
    return {"n": len(x), "outside_edges": outside, "bins": rows}


@s.tool("frequency_table", "Count how often each value occurs (strings or numbers), most frequent first, with percent and cumulative percent. "
        "Options: ignore_case and strip for text. Top 50 by default.",
        {"values": {"type": "array", "items": {}}, "top": {"type": "integer"}, "ignore_case": {"type": "boolean"}, "strip": {"type": "boolean"}}, ["values"])
def frequency_table(values, top=50, ignore_case=False, strip=False):
    if not isinstance(values, list) or not values:
        raise ValueError("values must be a non-empty list")
    if len(values) > 200000:
        raise ValueError("too many values (limit 200000)")
    c = Counter()
    for v in values:
        if isinstance(v, (list, dict)) or v is None:
            raise ValueError("values must be strings, numbers or booleans")
        if isinstance(v, str):
            v = v.strip() if strip else v
            v = v.lower() if ignore_case else v
        c[v] += 1
    top = max(1, min(int(top), 500))
    n, cum = len(values), 0
    rows = []
    for v, k in sorted(c.items(), key=lambda kv: (-kv[1], str(kv[0])))[:top]:
        cum += k
        rows.append({"value": v, "count": k, "percent": clean(100 * k / n), "cumulative_percent": clean(100 * cum / n)})
    return {"n": n, "distinct": len(c), "shown": len(rows), "table": rows}


if __name__ == "__main__":
    s.run()
