#!/usr/bin/env python3
"""MCP server: safe calculator built on ast (no eval/exec); float or exact-decimal mode, variables, DoS limits."""
import ast, math, os, sys
from decimal import Decimal, Context, ROUND_FLOOR, ROUND_HALF_EVEN, InvalidOperation, DivisionByZero, Overflow, localcontext
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server

# Limits: numbers, + - * / // % **, unary +/-, parentheses, functions sqrt sin cos tan log(=log10, or log(x, base)) ln exp abs round min max,
# constants pi and e, plus variables you pass. Anything else (other names, attributes, calls, strings, comparisons, ^) is rejected.
# float mode uses Python floats (0.1+0.2 shows float noise) but keeps integers exact; decimal mode is exact decimal arithmetic at the
# chosen precision (1-50 digits) and does NOT support sin/cos/tan. round() is round-half-even. Trig is in radians.
# DoS guards: 1000 characters, 300 syntax nodes, integers capped at 20000 bits, exponent capped at 10000 in magnitude.
s = Server("calc-safe", "0.1.0")
MAX_LEN, MAX_NODES, MAX_BITS, MAX_EXP, MAX_MANY = 1000, 300, 20000, 10000, 100
PI = "3.14159265358979323846264338327950288419716939937510"
E = "2.71828182845904523536028747135266249775724709369995"
FUNCS = {"sqrt", "sin", "cos", "tan", "log", "ln", "exp", "abs", "round", "min", "max"}
CONSTS = {"pi", "e"}
BIN = {ast.Add: "+", ast.Sub: "-", ast.Mult: "*", ast.Div: "/", ast.FloorDiv: "//", ast.Mod: "%", ast.Pow: "**"}


class Calc:
    def __init__(self, variables, mode, precision):
        self.dec = mode == "decimal"
        self.vars = {}
        if variables is not None and not isinstance(variables, dict):
            raise ValueError("variables must be an object, for example {\"x\": 2}")
        for k, v in (variables or {}).items():
            if not isinstance(k, str) or not k.isidentifier():
                raise ValueError(f"variable name {k!r} is not a valid identifier")
            if k in CONSTS or k in FUNCS:
                raise ValueError(f"variable name '{k}' is reserved")
            self.vars[k] = self.num(v, f"variable {k}")
        self.ctx = Context(prec=precision, rounding=ROUND_HALF_EVEN, Emax=10 ** 6, Emin=-10 ** 6,
                           traps=[InvalidOperation, DivisionByZero, Overflow])

    def num(self, v, label="number"):
        if isinstance(v, bool) or not isinstance(v, (int, float, str)):
            raise ValueError(f"{label} must be a number")
        if self.dec:
            try:
                d = Decimal(str(v).strip() if not isinstance(v, float) else repr(v))
            except Exception:
                raise ValueError(f"{label}: cannot read {v!r} as a number")
            if not d.is_finite() or abs(d.adjusted()) > 1000:
                raise ValueError(f"{label} is out of range")
            return d
        if isinstance(v, str):
            try:
                v = int(v) if v.strip().lstrip("+-").isdigit() else float(v)
            except ValueError:
                raise ValueError(f"{label}: cannot read {v!r} as a number")
        if isinstance(v, float) and not math.isfinite(v):
            raise ValueError(f"{label} must be finite")
        if isinstance(v, int) and v.bit_length() > MAX_BITS:
            raise ValueError(f"{label} is too large")
        return v

    def run(self, expr):
        if not isinstance(expr, str) or not expr.strip():
            raise ValueError("expression must be a non-empty string")
        if len(expr) > MAX_LEN:
            raise ValueError(f"expression too long (limit {MAX_LEN} characters)")
        try:
            tree = ast.parse(expr.strip(), mode="eval")
        except (SyntaxError, ValueError, MemoryError, RecursionError) as e:
            hint = " (use ** for powers, not ^)" if "^" in expr else ""
            raise ValueError(f"cannot parse expression: {getattr(e, 'msg', e)}{hint}")
        if sum(1 for _ in ast.walk(tree)) > MAX_NODES:
            raise ValueError(f"expression too complex (limit {MAX_NODES} syntax nodes)")
        try:
            with localcontext(self.ctx):
                return self.check(self.ev(tree.body))
        except RecursionError:
            raise ValueError("expression nested too deeply")
        except ZeroDivisionError:
            raise ValueError("division by zero")
        except (OverflowError, InvalidOperation, DivisionByZero, Overflow) as e:
            raise ValueError(f"result is out of range or undefined ({type(e).__name__})")

    def check(self, v):
        if isinstance(v, int) and not isinstance(v, bool) and v.bit_length() > MAX_BITS:
            raise ValueError("integer result too large")
        if isinstance(v, float) and not math.isfinite(v):
            raise ValueError("result is not a finite number")
        if isinstance(v, Decimal) and not v.is_finite():
            raise ValueError("result is not a finite number")
        return v

    def ev(self, n):
        if isinstance(n, ast.Constant):
            if isinstance(n.value, bool) or not isinstance(n.value, (int, float)):
                raise ValueError(f"only numbers are allowed, not {type(n.value).__name__}")
            v = n.value
            if isinstance(v, float) and not math.isfinite(v):
                raise ValueError("number literal out of range")
            return self.check(Decimal(repr(v)) if self.dec and isinstance(v, float) else (Decimal(v) if self.dec else v))
        if isinstance(n, ast.Name):
            if n.id == "pi":
                return +Decimal(PI) if self.dec else math.pi
            if n.id == "e":
                return +Decimal(E) if self.dec else math.e
            if n.id in self.vars:
                return self.vars[n.id]
            raise ValueError(f"unknown name '{n.id}' (pass it in variables, or use pi / e)")
        if isinstance(n, ast.UnaryOp) and isinstance(n.op, (ast.USub, ast.UAdd)):
            v = self.ev(n.operand)
            return -v if isinstance(n.op, ast.USub) else v
        if isinstance(n, ast.BinOp):
            if type(n.op) not in BIN:
                raise ValueError(f"operator {type(n.op).__name__} is not allowed" + (" (use ** for powers)" if isinstance(n.op, ast.BitXor) else ""))
            return self.check(self.binop(type(n.op), self.ev(n.left), self.ev(n.right)))
        if isinstance(n, ast.Call):
            if not isinstance(n.func, ast.Name) or n.func.id not in FUNCS:
                raise ValueError("only these functions may be called: " + ", ".join(sorted(FUNCS)))
            if n.keywords or any(isinstance(a, ast.Starred) for a in n.args):
                raise ValueError("keyword and starred arguments are not allowed")
            return self.check(self.call(n.func.id, [self.ev(a) for a in n.args]))
        if isinstance(n, ast.Attribute):
            raise ValueError("attribute access is not allowed")
        raise ValueError(f"{type(n).__name__} syntax is not allowed")

    def binop(self, op, a, b):
        if op is ast.Pow:
            if abs(b) > MAX_EXP:
                raise ValueError(f"exponent too large (limit {MAX_EXP})")
            if isinstance(a, int) and isinstance(b, int) and b > 0 and a.bit_length() * b > MAX_BITS:
                raise ValueError("power result would be too large")
            r = a ** b
            if isinstance(r, complex):
                raise ValueError("result is not a real number (negative base with fractional exponent)")
            return r
        if op is ast.Add: return a + b
        if op is ast.Sub: return a - b
        if op is ast.Mult:
            if isinstance(a, int) and isinstance(b, int) and a.bit_length() + b.bit_length() > MAX_BITS + 1:
                raise ValueError("integer result too large")
            return a * b
        if op is ast.Div:
            if b == 0:
                raise ValueError("division by zero")
            return a / b
        if b == 0:
            raise ValueError("division by zero")
        if self.dec:  # Python-style floor semantics for Decimal
            q = a // b
            if (a % b != 0) and ((a < 0) != (b < 0)):
                q -= 1
            return q if op is ast.FloorDiv else a - q * b
        return a // b if op is ast.FloorDiv else a % b

    def call(self, f, a):
        want = {"round": (1, 2), "log": (1, 2), "min": (1, 50), "max": (1, 50)}.get(f, (1, 1))
        if not want[0] <= len(a) <= want[1]:
            raise ValueError(f"{f}() takes {want[0]}" + (f" to {want[1]}" if want[1] != want[0] else "") + " argument(s)")
        d = self.dec
        if f in ("sin", "cos", "tan") and d:
            raise ValueError("sin/cos/tan are not available in decimal mode (use float mode)")
        x = a[0]
        if f == "abs": return abs(x)
        if f == "min": return min(a)
        if f == "max": return max(a)
        if f == "round":
            nd = 0
            if len(a) == 2:
                if int(a[1]) != a[1] or not -50 <= a[1] <= 50:
                    raise ValueError("round() digits must be a whole number from -50 to 50")
                nd = int(a[1])
            if d:
                r = x.quantize(Decimal(1).scaleb(-nd), rounding=ROUND_HALF_EVEN)
                return r if len(a) == 2 else r.to_integral_value()
            return round(x, nd) if len(a) == 2 else round(x)
        if f == "sqrt":
            if x < 0: raise ValueError("sqrt of a negative number")
            return x.sqrt() if d else math.sqrt(x)
        if f == "exp":
            if not d and x > 700: raise ValueError("exp argument too large")
            return x.exp() if d else math.exp(x)
        if f in ("ln", "log"):
            if x <= 0 or (len(a) == 2 and (a[1] <= 0 or a[1] == 1)):
                raise ValueError(f"{f}() needs a positive argument (and a positive base other than 1)")
            if len(a) == 2:
                return x.ln() / a[1].ln() if d else math.log(x) / math.log(a[1])
            if f == "ln": return x.ln() if d else math.log(x)
            return x.log10() if d else math.log10(x)
        return {"sin": math.sin, "cos": math.cos, "tan": math.tan}[f](float(x))


def render(v, dec):
    if isinstance(v, Decimal):
        return format(v, "f") if abs(v.adjusted()) < 1000 else str(v)
    return str(v)


def result_value(v, dec):
    if dec or isinstance(v, bool):
        return render(v, dec)
    if isinstance(v, int) and abs(v) > 2 ** 53:
        return str(v)  # keep exact integers beyond float range as text
    return v


def one(expr, variables, mode, precision):
    c = Calc(variables, mode, precision)
    v = c.run(expr)
    return {"expression": expr, "result": result_value(v, c.dec), "text": render(v, c.dec), "mode": mode}


def check_mode(mode, precision):
    if mode not in ("float", "decimal"):
        raise ValueError("mode must be 'float' or 'decimal'")
    if isinstance(precision, bool) or not isinstance(precision, int) or not 1 <= precision <= 50:
        raise ValueError("precision must be a whole number from 1 to 50 (decimal mode)")


PROPS = {"variables": {"type": "object", "description": "name -> number, e.g. {\"r\": 2.5}"},
         "mode": {"type": "string", "enum": ["float", "decimal"], "description": "default float"},
         "precision": {"type": "integer", "description": "significant digits in decimal mode, default 28, max 50"}}


@s.tool("evaluate", "Safely evaluate a maths expression: numbers, + - * / // % **, parentheses, sqrt sin cos tan log ln exp abs round min max, "
        "constants pi e, plus given variables. No other names, attributes or calls. Use mode 'decimal' for exact money-style arithmetic.",
        {"expression": {"type": "string"}, **PROPS}, ["expression"])
def evaluate(expression, variables=None, mode="float", precision=28):
    check_mode(mode, precision)
    return one(expression, variables, mode, precision)


@s.tool("evaluate_many", "Evaluate up to 100 expressions with shared variables; each returns a result or its own error (one bad item does not stop the rest).",
        {"expressions": {"type": "array", "items": {"type": "string"}}, **PROPS}, ["expressions"])
def evaluate_many(expressions, variables=None, mode="float", precision=28):
    check_mode(mode, precision)
    if not isinstance(expressions, list) or not expressions:
        raise ValueError("expressions must be a non-empty list")
    if len(expressions) > MAX_MANY:
        raise ValueError(f"at most {MAX_MANY} expressions")
    Calc(variables, mode, precision)  # validate variables once, fail loudly
    out = []
    for ex in expressions:
        try:
            out.append(one(ex, variables, mode, precision))
        except ValueError as e:
            out.append({"expression": ex if isinstance(ex, str) else repr(ex)[:80], "error": str(e)})
    return {"results": out, "errors": sum(1 for r in out if "error" in r)}


if __name__ == "__main__":
    s.run()
