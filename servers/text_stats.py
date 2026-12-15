#!/usr/bin/env python3
"""MCP server: text statistics (counts, reading time, keyword frequency and density, n-grams, repeated phrases, vocabulary richness)."""
import math, os, re, sys
from collections import Counter
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
from _sandbox import read_text

# Limits: English-oriented. Stopwords, sentence splitting and the syllable heuristic assume English;
# other languages still get sensible word/character counts but not reliable sentence or readability figures.
# Reading speed 238 wpm = average adult silent reading of non-fiction (Brysbaert 2019 meta-analysis,
# doi:10.1016/j.jml.2019.104047); speaking 150 wpm is a common rule of thumb for presentations. Both are averages.
# Words = runs of letters/digits (apostrophes and hyphens inside a word are kept). Analysis uses at most
# the first 400,000 words; results say when that happened.

s = Server("text-stats", "0.1.0")
MAX_CHARS = 2_000_000
MAX_WORDS = 400_000
READ_WPM, SPEAK_WPM = 238, 150
WORD = re.compile(r"\d+(?:[.,]\d+)+|[^\W_]+(?:['’\-][^\W_]+)*", re.UNICODE)
STOPWORDS = frozenset("""a about above after again against all am an and any are aren't as at be because been before being below between both but by
can can't cannot could couldn't did didn't do does doesn't doing don't down during each few for from further had hadn't has hasn't have haven't
having he he'd he'll he's her here here's hers herself him himself his how how's i i'd i'll i'm i've if in into is isn't it it's its itself
let's me more most mustn't my myself no nor not of off on once only or other ought our ours ourselves out over own same shan't she she'd she'll
she's should shouldn't so some such than that that's the their theirs them themselves then there there's these they they'd they'll they're
they've this those through to too under until up very was wasn't we we'd we'll we're we've were weren't what what's when when's where where's
which while who who's whom why why's will with won't would wouldn't you you'd you'll you're you've your yours yourself yourselves also just
us may might must shall yet via per etc however therefore thus""".replace("’", "'").split())
ABBREV = re.compile(r"\b(?:Mr|Mrs|Ms|Dr|Prof|Sr|Jr|St|vs|etc|e\.g|i\.e|No|Fig|approx|Inc|Ltd)\.$", re.I)

_PROP = {"text": {"type": "string", "description": "text (give this or path)"},
         "path": {"type": "string", "description": "file inside the allowed folder (MCP_ROOT)"},
         "strip_markdown": {"type": "boolean", "description": "ignore code blocks and Markdown/HTML syntax (default false)"}}


def get_text(text, path, strip_markdown=False):
    if (text is None) == (path is None):
        raise ValueError("give exactly one of 'text' or 'path'")
    if path is not None:
        t = read_text(path)
    else:
        if not isinstance(text, str):
            raise ValueError("'text' must be a string")
        if len(text) > MAX_CHARS:
            raise ValueError(f"text too large (limit {MAX_CHARS} characters)")
        t = text
    return demarkdown(t) if strip_markdown else t


def demarkdown(t):
    t = re.sub(r"^ {0,3}(`{3,}|~{3,}).*?^ {0,3}\1[`~]*[ \t]*$", "", t, flags=re.S | re.M)
    t = re.sub(r"<!--.*?-->", "", t, flags=re.S)
    t = re.sub(r"!\[([^\]]*)\]\([^)]*\)", r"\1", t)
    t = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", t)
    t = re.sub(r"<[^>\n]+>", "", t)
    t = re.sub(r"^ {0,3}(#{1,6}[ \t]+|>[ \t]?|[-*+][ \t]+|\d+[.)][ \t]+)", "", t, flags=re.M)
    return re.sub(r"[`*~]|(?<!\w)_|_(?!\w)", "", t)


def words(t):
    ws = WORD.findall(t.replace("’", "'"))
    return ws


def tokens(t):
    ws = [w.lower() for w in words(t)]
    note = None
    if len(ws) > MAX_WORDS:
        note = f"only the first {MAX_WORDS} of {len(ws)} words were analysed"
        ws = ws[:MAX_WORDS]
    return ws, note


def sentences(t):
    n = 0
    for para in re.split(r"\n\s*\n", t):
        para = para.strip()
        if not para or not WORD.search(para):
            continue
        parts, start = [], 0
        for m in re.finditer(r"[.!?]+[\"')\]]*\s+(?=[\"'(\[]?[A-Z0-9])", para):
            if ABBREV.search(para[start:m.start() + 1].rstrip("\"')] ")[-12:]):
                continue
            parts.append(para[start:m.end()])
            start = m.end()
        parts.append(para[start:])
        n += sum(1 for p in parts if WORD.search(p))
    return n


def syllables(w):
    w = re.sub(r"[^a-z]", "", w.lower())
    if not w:
        return 0
    if len(w) <= 3:
        return 1
    w = re.sub(r"(?:[^laeiouy]es|ed|[^laeiouy]e)$", "", w)
    w = re.sub(r"^y", "", w)
    return max(1, len(re.findall(r"[aeiouy]{1,2}", w)))


def fmt_time(minutes):
    sec = round(minutes * 60)
    return {"seconds": sec, "display": f"{sec // 60} min {sec % 60} s" if sec >= 60 else f"{sec} s"}


def pos_int(v, name, lo=1, hi=1000):
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        raise ValueError(f"{name} must be an integer from {lo} to {hi}")
    return v


@s.tool("stats", "Counts for text: words, characters (with and without spaces), sentences, paragraphs, lines, averages, reading and speaking time, and an approximate English Flesch reading ease score.",
        _PROP)
def stats(text=None, path=None, strip_markdown=False):
    t = get_text(text, path, strip_markdown)
    ws = words(t)
    nw, ns = len(ws), sentences(t)
    lines = t.splitlines()
    paras = [p for p in re.split(r"\n\s*\n", t) if p.strip()]
    out = {"words": nw, "characters": len(t), "characters_no_spaces": len(re.sub(r"\s", "", t)), "sentences": ns,
           "paragraphs": len(paras), "lines": len(lines), "non_empty_lines": sum(1 for l in lines if l.strip()),
           "avg_word_length": round(sum(len(w) for w in ws) / nw, 2) if nw else 0,
           "avg_words_per_sentence": round(nw / ns, 1) if ns else 0,
           "reading_time": fmt_time(nw / READ_WPM), "speaking_time": fmt_time(nw / SPEAK_WPM),
           "assumptions": f"reading {READ_WPM} wpm, speaking {SPEAK_WPM} wpm (averages)"}
    if nw >= 30 and ns:
        syl = sum(syllables(w) for w in ws)
        out["flesch_reading_ease_approx"] = round(206.835 - 1.015 * (nw / ns) - 84.6 * (syl / nw), 1)
        out["flesch_note"] = "English only; syllables are estimated, treat as +/- 5 points. 60-70 is plain English."
    return out


@s.tool("reading_time", "Estimate reading and speaking time with your own speeds (words per minute).",
        {**_PROP, "reading_wpm": {"type": "integer", "description": f"default {READ_WPM}"}, "speaking_wpm": {"type": "integer", "description": f"default {SPEAK_WPM}"}})
def reading_time(text=None, path=None, strip_markdown=False, reading_wpm=READ_WPM, speaking_wpm=SPEAK_WPM):
    pos_int(reading_wpm, "reading_wpm", 20, 2000)
    pos_int(speaking_wpm, "speaking_wpm", 20, 2000)
    nw = len(words(get_text(text, path, strip_markdown)))
    return {"words": nw, "reading_time": fmt_time(nw / reading_wpm), "speaking_time": fmt_time(nw / speaking_wpm)}


@s.tool("keyword_frequency", "Most frequent words with counts and density (% of all words), English stopwords removed by default.",
        {**_PROP, "top": {"type": "integer", "description": "default 20, max 200"}, "min_length": {"type": "integer", "description": "default 3"},
         "include_stopwords": {"type": "boolean"}})
def keyword_frequency(text=None, path=None, strip_markdown=False, top=20, min_length=3, include_stopwords=False):
    pos_int(top, "top", 1, 200)
    pos_int(min_length, "min_length", 1, 50)
    ws, note = tokens(get_text(text, path, strip_markdown))
    total = len(ws)
    c = Counter(w for w in ws if len(w) >= min_length and (include_stopwords or w not in STOPWORDS) and not w.isdigit())
    rows = [{"word": w, "count": n, "density_percent": round(100 * n / total, 2)} for w, n in c.most_common(top)]
    return {"total_words": total, "distinct_words": len(set(ws)), "keywords": rows, **({"note": note} if note else {})}


@s.tool("keyword_density", "Count given keywords or phrases (case-insensitive, whole words) and give each one's density as % of all words (phrase density counts phrase words / total words).",
        {**_PROP, "keywords": {"type": "array", "items": {"type": "string"}}}, ["keywords"])
def keyword_density(keywords, text=None, path=None, strip_markdown=False):
    if not isinstance(keywords, list) or not keywords or len(keywords) > 50 or not all(isinstance(k, str) and WORD.search(k) for k in keywords):
        raise ValueError("keywords must be 1-50 non-empty strings containing words")
    ws, note = tokens(get_text(text, path, strip_markdown))
    total, rows = len(ws), []
    for k in keywords:
        kw = [w.lower() for w in words(k)]
        n = len(kw)
        count = sum(1 for i in range(total - n + 1) if ws[i:i + n] == kw) if n <= total else 0
        rows.append({"keyword": k, "count": count, "density_percent": round(100 * count * n / total, 2) if total else 0})
    return {"total_words": total, "results": rows, **({"note": note} if note else {})}


@s.tool("ngrams", "Most common word n-grams (2 = bigrams, 3 = trigrams...). By default skips n-grams that start or end with a stopword.",
        {**_PROP, "n": {"type": "integer", "description": "2 to 8, default 2"}, "top": {"type": "integer", "description": "default 20"},
         "min_count": {"type": "integer", "description": "default 2"}, "include_stopword_edges": {"type": "boolean"}})
def ngrams(text=None, path=None, strip_markdown=False, n=2, top=20, min_count=2, include_stopword_edges=False):
    pos_int(n, "n", 1, 8)
    pos_int(top, "top", 1, 200)
    pos_int(min_count, "min_count", 1, 1000)
    ws, note = tokens(get_text(text, path, strip_markdown))
    c = Counter(tuple(ws[i:i + n]) for i in range(len(ws) - n + 1))
    rows = [(g, k) for g, k in c.most_common() if k >= min_count and (include_stopword_edges or (g[0] not in STOPWORDS and g[-1] not in STOPWORDS))]
    return {"n": n, "total_words": len(ws), "ngrams": [{"phrase": " ".join(g), "count": k} for g, k in rows[:top]], **({"note": note} if note else {})}


@s.tool("longest_words", "The longest distinct words in the text (URLs and very long tokens are shown but flagged).",
        {**_PROP, "top": {"type": "integer", "description": "default 10"}})
def longest_words(text=None, path=None, strip_markdown=False, top=10):
    pos_int(top, "top", 1, 200)
    seen = {}
    for w in words(get_text(text, path, strip_markdown)):
        seen.setdefault(w.lower(), w)
    ordered = sorted(seen.values(), key=lambda w: (-len(w), w.lower()))[:top]
    return [{"word": w[:60], "length": len(w), **({"suspicious": "very long, probably not a normal word"} if len(w) > 30 else {})} for w in ordered]


@s.tool("repeated_phrases", "Find phrases of min_words..max_words words that repeat at least min_count times (longest phrases first, sub-phrases of a longer phrase with the same count are dropped). Useful for spotting copy-paste and tics.",
        {**_PROP, "min_words": {"type": "integer", "description": "default 3"}, "max_words": {"type": "integer", "description": "default 8"},
         "min_count": {"type": "integer", "description": "default 2"}, "top": {"type": "integer", "description": "default 20"}})
def repeated_phrases(text=None, path=None, strip_markdown=False, min_words=3, max_words=8, min_count=2, top=20):
    pos_int(min_words, "min_words", 2, 20)
    pos_int(max_words, "max_words", 2, 20)
    pos_int(min_count, "min_count", 2, 1000)
    pos_int(top, "top", 1, 200)
    if min_words > max_words:
        raise ValueError("min_words must not be greater than max_words")
    ws, note = tokens(get_text(text, path, strip_markdown))
    kept, covered = [], set()  # a sub-phrase always occurs at least as often as its parent, so equal count means it is just part of it
    for n in range(max_words, min_words - 1, -1):
        c = Counter(tuple(ws[i:i + n]) for i in range(len(ws) - n + 1))
        for g, k in c.items():
            if k < min_count or all(w in STOPWORDS for w in g) or (g, k) in covered:
                continue
            kept.append((g, k))
            for m in range(min_words, n):
                for i in range(n - m + 1):
                    covered.add((g[i:i + m], k))
    kept.sort(key=lambda x: (-x[1] * len(x[0]), -x[1]))
    return {"total_words": len(ws), "phrases": [{"phrase": " ".join(g), "words": len(g), "count": k} for g, k in kept[:top]],
            "found": len(kept), **({"note": note} if note else {})}


@s.tool("vocabulary_richness", "Vocabulary richness: distinct words, type-token ratio, Guiraud's root TTR, moving-average TTR (window 100, length-independent) and hapax legomena (words used once). Raw TTR falls as texts get longer, so compare MATTR across lengths.",
        _PROP)
def vocabulary_richness(text=None, path=None, strip_markdown=False):
    ws, note = tokens(get_text(text, path, strip_markdown))
    n = len(ws)
    if n == 0:
        raise ValueError("no words found")
    c = Counter(ws)
    types = len(c)
    out = {"tokens": n, "types": types, "type_token_ratio": round(types / n, 3), "root_ttr": round(types / math.sqrt(n), 2),
           "hapax_legomena": sum(1 for v in c.values() if v == 1)}
    out["hapax_ratio"] = round(out["hapax_legomena"] / types, 3)
    win = 100
    if n >= win:
        cnt = Counter(ws[:win])
        tot, k = len(cnt), 1
        for i in range(win, n):
            out_w, in_w = ws[i - win], ws[i]
            cnt[out_w] -= 1
            if cnt[out_w] == 0:
                del cnt[out_w]
            cnt[in_w] += 1
            tot += len(cnt)
            k += 1
        out["mattr_100"] = round(tot / (k * win), 3)
    else:
        out["mattr_100"] = None
        out["mattr_note"] = "needs at least 100 words"
    if note:
        out["note"] = note
    return out


if __name__ == "__main__":
    s.run()
