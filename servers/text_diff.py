#!/usr/bin/env python3
"""MCP server: compare text and apply unified diffs (inline text or sandboxed files).

Limits: uses Python's difflib (a readable but not minimal diff, unlike git's Myers/patience); inputs capped at
2 MB; word diffs and similarity use at most 20,000 tokens; apply_patch handles ONE file's unified diff, is strict
(exact context, exact line numbers, no fuzz, no offset search) and ignores '\\ No newline at end of file'
markers (the original text's trailing-newline state is kept)."""
import difflib, os, re, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server
import _sandbox

s = Server("text-diff", "0.1.0")
MAX_TEXT = 2 * 1024 * 1024
MAX_TOKENS = 20000
MAX_DIFF_LINES = 2000
TOKEN_RX = re.compile(r"\s+|\w+|[^\w\s]", re.UNICODE)
HUNK_RX = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def _get(val, path, label):
    if val is not None and path:
        raise ValueError(f"{label}: give text or path, not both")
    if path:
        return _sandbox.read_text(path)
    if val is None:
        raise ValueError(f"{label}: provide text or path")
    if len(val) > MAX_TEXT:
        raise ValueError(f"{label} too large (limit {MAX_TEXT} characters)")
    return val


def _lines(t):
    """Split on \\n only (CR kept out when the text is CRLF); a trailing newline does not make an extra line."""
    if not t:
        return []
    ls = t.split("\n")
    if ls[-1] == "":
        ls.pop()
    return [l[:-1] if l.endswith("\r") else l for l in ls]


def _eol(t):
    return "\r\n" if "\r\n" in t else "\n"


def make_diff(a, b, an="a", bn="b", context=3):
    if not 0 <= context <= 50:
        raise ValueError("context must be 0-50")
    return list(difflib.unified_diff(_lines(a), _lines(b), an, bn, lineterm="", n=context))


def _tokens(t, label):
    toks = TOKEN_RX.findall(t)
    if len(toks) > MAX_TOKENS:
        raise ValueError(f"{label} has {len(toks)} tokens; limit {MAX_TOKENS}")
    return toks


def apply_unified(text, patch):
    patch_lines = patch.replace("\r\n", "\n").split("\n")
    while patch_lines and patch_lines[-1] == "":
        patch_lines.pop()
    if not patch_lines:
        raise ValueError("empty patch")
    src = _lines(text)
    out, pos = [], 0  # pos: next unread index in src
    i, hunks, added, removed, files = 0, 0, 0, 0, 0
    while i < len(patch_lines):
        ln = patch_lines[i]
        if ln.startswith("--- "):
            files += 1
            if files > 1:
                raise ValueError("patch touches more than one file; apply_patch handles a single file")
            i += 1
            continue
        if ln.startswith(("+++ ", "diff ", "index ", "new file", "deleted file", "similarity", "rename ")):
            i += 1
            continue
        m = HUNK_RX.match(ln)
        if not m:
            raise ValueError(f"line {i + 1} of patch is not a hunk header or file header: {ln[:80]!r}")
        old_start, old_n = int(m.group(1)), int(m.group(2) if m.group(2) is not None else 1)
        new_n = int(m.group(4) if m.group(4) is not None else 1)
        i += 1
        hunk = []
        while i < len(patch_lines) and not patch_lines[i].startswith("@@ "):
            l = patch_lines[i]
            if l.startswith("--- ") and i + 1 < len(patch_lines) and patch_lines[i + 1].startswith("+++ ") and len(hunk) >= old_n + new_n:
                break
            if l.startswith("\\"):
                i += 1
                continue
            if l == "":
                l = " "
            if l[0] not in " +-":
                raise ValueError(f"hunk {hunks + 1}: bad line {i + 1} in patch: {l[:80]!r}")
            hunk.append(l)
            i += 1
        olds = [l[1:] for l in hunk if l[0] in " -"]
        news = [l[1:] for l in hunk if l[0] in " +"]
        if len(olds) != old_n or len(news) != new_n:
            raise ValueError(f"hunk {hunks + 1}: line counts do not match its header (corrupt patch)")
        start = old_start if old_n == 0 else old_start - 1
        if start < pos:
            raise ValueError(f"hunk {hunks + 1}: overlaps or is out of order with the previous hunk")
        if start + old_n > len(src):
            raise ValueError(f"hunk {hunks + 1}: expects lines {start + 1}-{start + old_n} but the text has {len(src)} lines")
        for k, want in enumerate(olds):
            if src[start + k] != want:
                raise ValueError(f"hunk {hunks + 1}: does not match at line {start + k + 1}: expected {want[:80]!r}, found {src[start + k][:80]!r}. Nothing applied.")
        out += src[pos:start]
        for l in hunk:
            if l[0] == " ":
                out.append(l[1:])
            elif l[0] == "+":
                out.append(l[1:])
                added += 1
            else:
                removed += 1
        pos = start + old_n
        hunks += 1
    if hunks == 0:
        raise ValueError("patch contains no hunks")
    out += src[pos:]
    eol = _eol(text)
    keep_nl = text.endswith("\n") or not text
    res = eol.join(out) + (eol if out and keep_nl else "")
    return {"result": res, "hunks_applied": hunks, "lines_added": added, "lines_removed": removed}


def _ratio(a, b, mode):
    if mode == "chars":
        if max(len(a), len(b)) > MAX_TOKENS:
            raise ValueError(f"chars mode limited to {MAX_TOKENS} characters per side; use mode 'lines' or 'words'")
        x, y = a, b
    elif mode == "words":
        x, y = _tokens(a, "a"), _tokens(b, "b")
        x, y = [t for t in x if not t.isspace()], [t for t in y if not t.isspace()]
    elif mode == "lines":
        x, y = _lines(a), _lines(b)
        if max(len(x), len(y)) > MAX_TOKENS:
            raise ValueError(f"too many lines (limit {MAX_TOKENS})")
    else:
        raise ValueError("mode must be chars, words or lines")
    if not x and not y:
        return 1.0
    return difflib.SequenceMatcher(None, x, y, autojunk=False).ratio()


AB = {"a": {"type": "string", "description": "First text"}, "b": {"type": "string", "description": "Second text"},
      "a_path": {"type": "string", "description": "Or file path (sandboxed)"}, "b_path": {"type": "string"}}


@s.tool("unified_diff", "Unified diff (git-style hunks) between two texts. Output capped at 2000 lines.",
        {**AB, "context": {"type": "integer", "description": "context lines, default 3"},
         "a_label": {"type": "string"}, "b_label": {"type": "string"}})
def unified_diff(a=None, b=None, a_path=None, b_path=None, context=3, a_label=None, b_label=None):
    ta, tb = _get(a, a_path, "a"), _get(b, b_path, "b")
    d = make_diff(ta, tb, a_label or a_path or "a", b_label or b_path or "b", int(context))
    return {"identical": not d, "truncated": len(d) > MAX_DIFF_LINES, "diff": "\n".join(d[:MAX_DIFF_LINES])}


@s.tool("word_diff", "Word-level diff: [-removed-] and {+added+} markers inline, plus counts. Good for prose edits.",
        AB)
def word_diff(a=None, b=None, a_path=None, b_path=None):
    ta, tb = _get(a, a_path, "a"), _get(b, b_path, "b")
    x, y = _tokens(ta, "a"), _tokens(tb, "b")
    out, add, rem = [], 0, 0
    for op, i1, i2, j1, j2 in difflib.SequenceMatcher(None, x, y, autojunk=False).get_opcodes():
        if op == "equal":
            out.append("".join(x[i1:i2]))
            continue
        if i2 > i1:
            out.append("[-" + "".join(x[i1:i2]) + "-]")
            rem += sum(1 for t in x[i1:i2] if not t.isspace())
        if j2 > j1:
            out.append("{+" + "".join(y[j1:j2]) + "+}")
            add += sum(1 for t in y[j1:j2] if not t.isspace())
    res = "".join(out)
    return {"identical": ta == tb, "words_added": add, "words_removed": rem, "marked_up": res[:20000], "truncated": len(res) > 20000}


@s.tool("similarity_ratio", "Similarity from 0.0 to 1.0 (difflib ratio = 2*matches/total) by chars, words or lines.",
        {**AB, "mode": {"type": "string", "enum": ["chars", "words", "lines"]}})
def similarity_ratio(a=None, b=None, a_path=None, b_path=None, mode="chars"):
    ta, tb = _get(a, a_path, "a"), _get(b, b_path, "b")
    r = _ratio(ta, tb, mode)
    return {"ratio": round(r, 4), "percent": round(r * 100, 1), "mode": mode}


@s.tool("apply_patch", "Apply a single-file unified diff to text, strictly: every context and removed line must match exactly at the stated line number, otherwise nothing is applied and the mismatch is reported. Returns the patched text; writes nothing.",
        {"text": {"type": "string", "description": "Original text"}, "path": {"type": "string", "description": "Or original file path (sandboxed)"},
         "patch": {"type": "string", "description": "Unified diff"}}, ["patch"])
def apply_patch(patch, text=None, path=None):
    orig = _get(text, path, "original")
    if len(patch) > MAX_TEXT:
        raise ValueError("patch too large")
    return apply_unified(orig, patch)


@s.tool("compare_files", "Compare two files inside the allowed folder: identical?, line counts, similarity and a capped unified diff.",
        {"a_path": {"type": "string"}, "b_path": {"type": "string"}, "context": {"type": "integer"}}, ["a_path", "b_path"])
def compare_files(a_path, b_path, context=3):
    ta, tb = _sandbox.read_text(a_path), _sandbox.read_text(b_path)
    d = make_diff(ta, tb, a_path, b_path, int(context))
    try:
        ratio = round(_ratio(ta, tb, "lines"), 4)
    except ValueError:
        ratio = None
    return {"identical": ta == tb, "a_lines": len(_lines(ta)), "b_lines": len(_lines(tb)), "line_similarity": ratio,
            "truncated": len(d) > MAX_DIFF_LINES, "diff": "\n".join(d[:MAX_DIFF_LINES])}


if __name__ == "__main__":
    s.run()
