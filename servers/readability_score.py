#!/usr/bin/env python3
"""MCP server: readability scores (Flesch, Flesch-Kincaid, SMOG, Gunning fog), long sentences and passive-voice hints for English text."""
import math, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server

# Limits: English only. Syllables come from a vowel-group heuristic (silent-e and -ed/-es rules), accurate to
# roughly +/-5% on ordinary prose but wrong on some names, acronyms and loanwords, so scores are APPROXIMATE
# and can differ from other tools by a point or two. "Complex words" (3+ syllables) include proper nouns and
# common -ing/-ed/-es forms, which slightly inflates Gunning fog/SMOG. SMOG is designed for 30+ sentences; with
# fewer it is shown but flagged. Passive-voice detection is a pattern hint (be/get verb + participle), not grammar parsing.
MAX_CHARS = 200000
WPM = 238  # average adult silent reading speed (Brysbaert 2019 meta-analysis, non-fiction)
s = Server("readability-score", "0.1.0")
WORD = re.compile(r"[A-Za-z]+(?:['’][A-Za-z]+)*")
ABBR = re.compile(r"\b(Mr|Mrs|Ms|Dr|Prof|St|Sr|Jr|vs|etc|e\.g|i\.e|No|Inc|Ltd|Co|approx)\.", re.I)
IRREG = ("been done seen taken given known shown made found built sent held kept left lost paid sold told thought brought bought caught taught "
         "written broken chosen spoken driven eaten fallen forgotten hidden ridden risen stolen worn won run begun drawn grown thrown blown flown "
         "born bound cut put set shut hit read let hurt").split()
PASSIVE = re.compile(r"\b(?:am|is|are|was|were|be|been|being|get|gets|got|getting)\s+(?:\w+ly\s+)?(?:not\s+)?(\w+)\b", re.I)


def syllables(word):
    w = re.sub(r"[^a-z]", "", word.lower())
    if not w:
        return 0
    if len(w) <= 3:
        return 1
    n = len(re.findall(r"[aeiouy]+", w))
    if w.endswith("e") and not w.endswith(("le", "ee", "ie", "ye")) and n > 1:
        n -= 1
    elif w.endswith("ed") and not w.endswith(("ted", "ded")) and n > 1:
        n -= 1
    elif w.endswith("es") and not re.search(r"(s|x|z|ch|sh|ce|ge|se|ze)es$", w) and n > 1:
        n -= 1
    return max(1, n)


def sentences(text):
    t = text.replace("\r", "")
    t = ABBR.sub(lambda m: m.group(0)[:-1] + "\x00", t)
    t = re.sub(r"(\d)\.(\d)", "\\1\x00\\2", t)
    t = re.sub(r"\.{3,}", "\x01", t)
    parts = re.split(r"(?<=[.!?])[\"')\]]*\s+|\n\s*\n|\n(?=\s*[-*•\d]+[.)]?\s)", t)
    out = []
    for p in parts:
        p = " ".join(p.replace("\x00", ".").replace("\x01", "...").split())
        if len(WORD.findall(p)) >= 1:
            out.append(p)
    return out


def passive_hints(sents):
    hits = []
    for st in sents:
        for m in PASSIVE.finditer(st):
            w = m.group(1).lower()
            if (w.endswith("ed") and len(w) > 4) or w in IRREG:
                if w in ("need", "indeed", "hundred", "red", "bed", "speed", "feed", "seed", "breed"): continue
                hits.append(st[max(0, m.start() - 10): m.end() + 25].strip()); break
    return hits


def clean(text):
    if not isinstance(text, str) or not text.strip():
        raise ValueError("text must be a non-empty string")
    if len(text) > MAX_CHARS:
        raise ValueError(f"text too long (limit {MAX_CHARS} characters)")
    return text


def band(fre):
    for lim, label in ((90, "very easy (about age 11)"), (80, "easy"), (70, "fairly easy"), (60, "plain English (about age 13-15)"),
                       (50, "fairly difficult"), (30, "difficult (degree level)"), (-1000, "very difficult")):
        if fre >= lim:
            return label


def score(text):
    text = clean(text)
    sents = sentences(text)
    words = WORD.findall(text)
    if not words or not sents:
        raise ValueError("no words found in text")
    syl = [syllables(w) for w in words]
    W, S, SY = len(words), len(sents), sum(syl)
    poly = sum(1 for n in syl if n >= 3)
    wps, spw = W / S, SY / W
    fre = 206.835 - 1.015 * wps - 84.6 * spw
    fk = 0.39 * wps + 11.8 * spw - 15.59
    smog = 1.043 * math.sqrt(poly * 30 / S) + 3.1291
    fog = 0.4 * (wps + 100 * poly / W)
    pas = passive_hints(sents)
    r = lambda x: round(x, 1)
    notes = ["Approximate: syllables are counted by heuristic; English only."]
    if S < 30:
        notes.append(f"SMOG is meant for 30+ sentences; this text has {S}, so treat it as rough.")
    if W < 100:
        notes.append("Very short text: all formulas are unreliable below about 100 words.")
    return {"words": W, "sentences": S, "syllables": SY, "complex_words": poly,
            "avg_sentence_length": r(wps), "avg_syllables_per_word": round(spw, 2),
            "flesch_reading_ease": r(fre), "flesch_reading_ease_band": band(fre), "flesch_kincaid_grade": r(fk),
            "smog_index": r(smog), "gunning_fog": r(fog),
            "long_sentences_over_25_words": sum(1 for x in sents if len(WORD.findall(x)) > 25),
            "passive_voice_hints": len(pas), "passive_voice_percent_of_sentences": r(100 * len(pas) / S),
            "reading_time_minutes": round(W / WPM, 1), "notes": notes}


@s.tool("score_text", "Readability of English text: Flesch Reading Ease, Flesch-Kincaid grade, SMOG, Gunning fog, average sentence length, passive-voice hint count and reading time. Syllable counting is a documented heuristic, so scores are approximate.",
        {"text": {"type": "string"}}, ["text"])
def score_text(text):
    return score(text)


@s.tool("long_sentences", "List the longest sentences (over a word threshold) and passive-voice hints so they can be rewritten.",
        {"text": {"type": "string"}, "min_words": {"type": "integer", "description": "default 25"}, "limit": {"type": "integer", "description": "default 10, max 50"}}, ["text"])
def long_sentences(text, min_words=25, limit=10):
    text = clean(text)
    if not isinstance(min_words, int) or min_words < 5 or min_words > 200:
        raise ValueError("min_words must be an integer from 5 to 200")
    if not isinstance(limit, int) or limit < 1:
        raise ValueError("limit must be a positive integer")
    limit = min(limit, 50)
    sents = sentences(text)
    longs = sorted(((len(WORD.findall(x)), x) for x in sents if len(WORD.findall(x)) > min_words), reverse=True)
    pas = passive_hints(sents)
    return {"sentences": len(sents), "over_threshold": len(longs), "threshold_words": min_words,
            "longest": [{"words": n, "sentence": x[:400]} for n, x in longs[:limit]],
            "passive_voice_hints": pas[:limit], "note": "Passive hints are pattern matches (be/get verb + participle) and can be wrong."}


@s.tool("compare_texts", "Compare readability of two texts (for example before and after an edit) and say which is easier to read.",
        {"text_a": {"type": "string"}, "text_b": {"type": "string"}}, ["text_a", "text_b"])
def compare_texts(text_a, text_b):
    a, b = score(text_a), score(text_b)
    keys = ["words", "avg_sentence_length", "flesch_reading_ease", "flesch_kincaid_grade", "smog_index", "gunning_fog", "passive_voice_hints", "reading_time_minutes"]
    diff = {k: round(b[k] - a[k], 1) for k in keys}
    d = b["flesch_reading_ease"] - a["flesch_reading_ease"]
    verdict = "about the same" if abs(d) < 2 else ("B is easier to read" if d > 0 else "A is easier to read")
    return {"a": {k: a[k] for k in keys}, "b": {k: b[k] for k in keys}, "b_minus_a": diff, "verdict": verdict,
            "note": "Verdict uses Flesch Reading Ease (difference under 2 points is treated as noise). Approximate scores."}


if __name__ == "__main__":
    s.run()
