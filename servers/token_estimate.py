#!/usr/bin/env python3
"""MCP server: rough token counts, budget fitting, chunking and cost estimates for LLM prompts (heuristic, not a real tokenizer)."""
import math, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server

# HONEST LIMITS: this is NOT a tokenizer. Different models tokenise differently. Heuristics:
#   prose: mean of (chars/4) and (words*1.3), typical for English; expected error roughly -25%..+30%.
#   code:  mean of (chars/3.2) and (word-runs*1.3 + symbols*0.75 + lines*0.5); expected error roughly +-35%.
#   CJK characters: counted as 1.0 token each (real value is often 1-2); non-ASCII non-CJK chars (accents, emoji) 0.75 extra each.
# Do not use for hard limits without a safety margin (the results include a range; use the high end).
s = Server("token-estimate", "0.1.0")

MAX_CHARS = 5_000_000
MAX_CHUNKS_IN = 10000
MAX_CHUNKS_OUT = 100
LOW, HIGH = 0.75, 1.30
CJK = re.compile("[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uac00-\ud7af]")
WORD = re.compile(r"[A-Za-z0-9_]+")
SYMBOL = re.compile(r"[^\sA-Za-z0-9_]")
CODE_HINT = re.compile(r"(^\s*(def |class |import |from \S+ import |function |const |let |var |public |private |#include|package )|=>|\{\s*$|;\s*$|</?\w+[^>]*>|\w+\(.*\)\s*[:{]?\s*$)", re.M)


def _num(v, name, lo=None, hi=None, integer=False):
    if isinstance(v, bool) or not isinstance(v, (int, float)) or math.isnan(v) or math.isinf(v):
        raise ValueError(f"{name} must be a finite number")
    if integer and int(v) != v:
        raise ValueError(f"{name} must be a whole number")
    if lo is not None and v < lo:
        raise ValueError(f"{name} must be >= {lo}")
    if hi is not None and v > hi:
        raise ValueError(f"{name} must be <= {hi}")
    return int(v) if integer else v


def _text(t):
    if not isinstance(t, str):
        raise ValueError("text must be a string")
    if len(t) > MAX_CHARS:
        raise ValueError(f"text too long (limit {MAX_CHARS} characters)")
    return t


def detect_kind(text):
    body = text.strip()
    if not body:
        return "prose"
    nonspace = re.sub(r"\s", "", body)
    sym = len(SYMBOL.findall(nonspace)) / max(1, len(nonspace))
    hints = len(CODE_HINT.findall(body))
    lines = max(1, body.count("\n") + 1)
    if sym > 0.22 or (hints >= 2 and hints / lines > 0.15):
        return "code"
    return "prose"


def estimate(text, kind="auto"):
    text = _text(text)
    if kind not in ("prose", "code", "auto"):
        raise ValueError("kind must be prose, code or auto")
    used = detect_kind(text) if kind == "auto" else kind
    if not text:
        return {"tokens": 0, "low": 0, "high": 0, "kind_used": used}
    cjk = len(CJK.findall(text))
    rest = CJK.sub(" ", text)
    nonascii = sum(1 for c in rest if ord(c) > 127 and not c.isspace())
    chars = len(rest) - nonascii
    if used == "prose":
        words = len(WORD.findall(rest))
        base = 0.5 * (chars / 4) + 0.5 * (words * 1.3)
    else:
        runs = len(WORD.findall(rest))
        syms = len(SYMBOL.findall(rest)) - nonascii
        base = 0.5 * (chars / 3.2) + 0.5 * (runs * 1.3 + max(0, syms) * 0.75 + (rest.count("\n") + 1) * 0.5)
    total = max(1, math.ceil(base + cjk * 1.0 + nonascii * 0.75))
    margin = 0.5 if cjk > len(text) * 0.3 else 0
    return {"tokens": total, "low": math.floor(total * (LOW - margin / 2)), "high": math.ceil(total * (HIGH + margin)), "kind_used": used}


@s.tool("estimate_tokens",
        "Estimate the token count of text with documented heuristics. NOT a real tokenizer: expect roughly -25%..+30% error for English prose, "
        "about +-35% for code, worse for non-English text. Returns an estimate plus a low/high range; use the high end for safety.",
        {"text": {"type": "string"}, "kind": {"type": "string", "enum": ["prose", "code", "auto"], "description": "default auto"}}, ["text"])
def estimate_tokens(text, kind="auto"):
    r = estimate(text, kind)
    r.update({"characters": len(text), "method": "heuristic (chars/4 and words*1.3 for prose; symbol-aware for code)",
              "note": "Approximation only; the model's real tokenizer will differ."})
    return r


@s.tool("fit_to_budget",
        "Choose which text chunks fit in a token budget (estimated, see estimate_tokens). strategy: prefix (stop at first chunk that does not fit), "
        "skip (keep order, skip chunks that do not fit), latest (prefer the end of the list). Optional reserve is held back for the answer.",
        {"chunks": {"type": "array", "items": {"type": "string"}, "description": "up to 10000 strings"},
         "budget": {"type": "integer"}, "reserve": {"type": "integer", "description": "tokens to hold back, default 0"},
         "strategy": {"type": "string", "enum": ["prefix", "skip", "latest"]}, "kind": {"type": "string", "enum": ["prose", "code", "auto"]}},
        ["chunks", "budget"])
def fit_to_budget(chunks, budget, reserve=0, strategy="prefix", kind="auto"):
    if not isinstance(chunks, list) or not all(isinstance(c, str) for c in chunks):
        raise ValueError("chunks must be an array of strings")
    if len(chunks) > MAX_CHUNKS_IN:
        raise ValueError(f"too many chunks (limit {MAX_CHUNKS_IN})")
    if strategy not in ("prefix", "skip", "latest"):
        raise ValueError("strategy must be prefix, skip or latest")
    budget = _num(budget, "budget", 0, integer=True)
    reserve = _num(reserve, "reserve", 0, integer=True)
    if sum(len(c) for c in chunks) > MAX_CHARS:
        raise ValueError(f"total text too long (limit {MAX_CHARS} characters)")
    avail = max(0, budget - reserve)
    costs = [estimate(c, kind)["tokens"] for c in chunks]
    order = list(range(len(chunks)))
    if strategy == "latest":
        order.reverse()
    kept, used = [], 0
    for i in order:
        if used + costs[i] <= avail:
            kept.append(i)
            used += costs[i]
        elif strategy in ("prefix", "latest"):
            break
    kept.sort()
    dropped = [i for i in range(len(chunks)) if i not in set(kept)]
    return {"kept_indices": kept[:500], "kept_count": len(kept), "dropped_indices": dropped[:500], "dropped_count": len(dropped),
            "estimated_tokens_used": used, "available": avail, "per_chunk_tokens": costs[:200],
            "note": "Estimates only; leave a safety margin (actual use may be ~30% higher)."}


@s.tool("chunk_text",
        "Split text into chunks of about max_tokens (estimated) with optional token overlap, breaking at paragraph, line, sentence or word "
        "boundaries. Returns at most 100 chunks; 'truncated' says if more exist.",
        {"text": {"type": "string"}, "max_tokens": {"type": "integer"}, "overlap": {"type": "integer", "description": "tokens, default 0, must be < max_tokens"},
         "kind": {"type": "string", "enum": ["prose", "code", "auto"]}}, ["text", "max_tokens"])
def chunk_text(text, max_tokens, overlap=0, kind="auto"):
    text = _text(text)
    max_tokens = _num(max_tokens, "max_tokens", 1, integer=True)
    overlap = _num(overlap, "overlap", 0, integer=True)
    if overlap >= max_tokens:
        raise ValueError("overlap must be smaller than max_tokens")
    if not text.strip():
        return {"chunks": [], "count": 0, "truncated": False}
    est = estimate(text, kind)
    cpt = max(0.5, len(text) / max(1, est["tokens"]))  # characters per estimated token for this text
    size = max(1, int(max_tokens * cpt))
    ov = int(overlap * cpt)
    n = len(text)
    out, start, truncated = [], 0, False
    while start < n:
        end = min(n, start + size)
        if end < n:
            lo = start + size // 2
            cut = -1
            for sep in ("\n\n", "\n", ". ", "? ", "! ", " "):
                k = text.rfind(sep, lo, end)
                if k != -1:
                    cut = k + len(sep)
                    break
            if cut != -1:
                end = cut
        piece = text[start:end]
        if len(out) >= MAX_CHUNKS_OUT:
            truncated = True
            break
        out.append({"index": len(out), "start": start, "end": end, "estimated_tokens": estimate(piece, kind)["tokens"], "text": piece})
        if end >= n:
            break
        nxt = end - ov
        if nxt <= start:
            nxt = end
        if ov and nxt < end:  # move overlap start forward to a word boundary
            sp = text.find(" ", nxt, end)
            if sp != -1:
                nxt = sp + 1
        start = nxt
    return {"chunks": out, "count": len(out), "truncated": truncated,
            "note": "Chunk sizes use heuristic estimates; a real tokenizer may give different counts."}


@s.tool("cost_estimate",
        "Compute a cost from token counts and prices YOU supply (per million tokens). No prices are built in; look up current prices from the provider.",
        {"tokens": {"type": "number", "description": "input tokens"}, "price_per_million": {"type": "number"},
         "output_tokens": {"type": "number"}, "output_price_per_million": {"type": "number"},
         "requests": {"type": "integer", "description": "multiply by this many calls, default 1"}, "currency": {"type": "string"}},
        ["tokens", "price_per_million"])
def cost_estimate(tokens, price_per_million, output_tokens=0, output_price_per_million=None, requests=1, currency="USD"):
    tokens = _num(tokens, "tokens", 0)
    price = _num(price_per_million, "price_per_million", 0)
    out_t = _num(output_tokens, "output_tokens", 0)
    out_p = price if output_price_per_million is None else _num(output_price_per_million, "output_price_per_million", 0)
    req = _num(requests, "requests", 1, 10_000_000, integer=True)
    if not isinstance(currency, str) or not 1 <= len(currency) <= 8:
        raise ValueError("currency must be a short string")
    in_cost, out_cost = tokens / 1e6 * price, out_t / 1e6 * out_p
    return {"currency": currency, "input_cost_per_request": round(in_cost, 6), "output_cost_per_request": round(out_cost, 6),
            "cost_per_request": round(in_cost + out_cost, 6), "requests": req, "total_cost": round((in_cost + out_cost) * req, 6),
            "note": "Uses the prices you supplied; no built-in prices. Token counts from estimate_tokens are approximate."}


if __name__ == "__main__":
    s.run()
