#!/usr/bin/env python3
"""MCP server: estimate password strength offline and generate random passphrases. NEVER paste a real password into any AI tool."""
import math, os, re, secrets, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from mcpkit import Server

# HONEST LIMITS: entropy here is a rough estimate (charset size x length minus pattern penalties). It does not know your
# personal details, leaked-password databases (only ~100 common passwords are embedded), or real cracker rule sets. The result never
# contains the password itself. A password you paste into an AI tool is sent to that service: treat it as exposed. Test a throwaway
# of the same style instead. generate_passphrase output also passes through the AI conversation: use it for demos or low-stakes
# accounts, and generate real ones in your password manager.
s = Server("password-strength", "0.1.0")
MAX_LEN = 256

COMMON = set("""123456 password 12345678 qwerty 123456789 12345 1234 111111 1234567 dragon 123123 baseball abc123 football monkey letmein
696969 shadow master 666666 qwertyuiop 123321 mustang 1234567890 michael 654321 superman 1qaz2wsx 7777777 121212 000000 qazwsx
123qwe killer trustno1 jordan jennifer zxcvbnm asdfgh hunter buster soccer harley batman andrew tigger sunshine iloveyou
2000 charlie robert thomas hockey ranger daniel starwars klaster 112233 george computer michelle jessica pepper 1111 zxcvbn
555555 11111111 131313 freedom 777777 pass maggie 159753 aaaaaa ginger princess joshua cheese amanda summer love ashley
nicole chelsea biteme matthew access yankees 987654321 dallas austin thunder taylor matrix welcome admin passw0rd password1
password123 admin123 letmein1 qwerty123 changeme secret login guest test root""".split())
LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "@": "a", "$": "s", "!": "i", "|": "l", "+": "t"})
LEET_CHARS = set("013457 8@$!|+".replace(" ", ""))
ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "qazwsxedcrfvtgbyhnujmikolp"]
WORDS = """able acid aged also area army away baby back ball band bank base bath bear beat been beer bell belt bend best bike bird
blue boat body bold bone book born boss both bowl bulk burn bush busy cafe cake call calm came camp card care cart case cash cast cave
cell chef chin city clay clip club coal coat code coin cold come cook cool cope copy cord core corn cost crew crop cube curl cute dark
data dawn deal dear deck deep deer desk dial dice dine dish dock dome door dose down draw drip drum duck dust duty each earn ease east
easy echo edge exit face fact fair fall farm fast fate fern file fill film find fine fire firm fish five flag flat flip flow foam fold
folk food foot fork form fort four free frog fuel full fund gain game gate gear gift girl give glad glow goal goat gold golf good grab
gray grid grin grow gulf hair half hall hand hang hard harp hawk heal heap heat help herb hero hide high hill hint hold hole home hood
hope horn host hour huge hunt idea inch iron isle jade jazz join jolly jump june jury keen keep kelp kind king kite knee knit know lace
lake lamb lamp land lane lark last late lawn lazy lead leaf lean left lend lens life lift lime line link lion list live loaf loan lock
loft long look loop lord loud luck lung lush made mail main make mall many maple mark mask mast meal melt menu mesh mild mile milk mind
mint moat mole moon more moss most move much myth nail name navy near neat nest news nice nine node noon nose note oats ocean oil okay
once only open oval oven pace pack page pail palm park part past path peak pear peel pine pink pipe plan play plot plum pole pond pony
pool port pour pray pull pump pure quay quick quiz race rack rain ramp rare reed rent rest rice rich ride ring rise road roam robe rock
roof room root rope rose ruby rule rush sack safe sage sail salt sand save scan seal seat seed self sell shed ship shoe shop show side
sign silk sing sink site size skip slab slim slow snow soap soft soil sold solo song soon sort soup span spin spot star stay stem step
stir stop swan swim tail tall tank tape task team tent term test text thaw tide tidy tile time tiny tire toad tone tool tour town trail
tree trim trip true tuba tune turn twin type unit upon urge used vale vase vast verb very view vine void wade wake walk wall warm wave
weak wear weed week well west whale wheel wide wild will wind wine wing wire wise wish wolf wood wool word work worm yard yarn year
yoga zero zinc zone zoom""".split()

KEYBOARD = []
for row in ROWS:
    KEYBOARD += [row, row[::-1]]


def _pool(pw):
    n = 0
    if re.search(r"[a-z]", pw): n += 26
    if re.search(r"[A-Z]", pw): n += 26
    if re.search(r"\d", pw): n += 10
    if re.search(r"[ -/:-@\[-`{-~]", pw): n += 33
    if re.search(r"[^\x00-\x7f]", pw): n += 100
    return max(n, 1)


def _walk_runs(lower):
    """Find keyboard walks, ascending/descending sequences and repeated characters (>=3 long). Returns [(start,end,kind)]."""
    found, n = [], len(lower)
    i = 0
    while i < n:
        j = i
        while j + 1 < n and lower[j + 1] == lower[i]:
            j += 1
        if j - i + 1 >= 3:
            found.append((i, j + 1, "repeat"))
        i = j + 1
    for kind, check in (("sequence", None), ("keyboard", None)):
        i = 0
        while i < n - 2:
            best = 0
            if kind == "sequence":
                d = ord(lower[i + 1]) - ord(lower[i])
                if d in (1, -1) and lower[i].isalnum():
                    k = i + 1
                    while k + 1 < n and ord(lower[k + 1]) - ord(lower[k]) == d and lower[k + 1].isalnum():
                        k += 1
                    best = k - i + 1
            else:
                for row in KEYBOARD:
                    p = row.find(lower[i:i + 3])
                    if p != -1:
                        k = 3
                        while i + k < n and p + k < len(row) and row[p + k] == lower[i + k]:
                            k += 1
                        best = max(best, k)
            if best >= 3:
                found.append((i, i + best, kind))
                i += best
            else:
                i += 1
    return found


def analyse(pw):
    lower = pw.lower()
    deleet = lower.translate(LEET)
    stripped = re.sub(r"[\d\W_]+$", "", lower)
    deleet_stripped = re.sub(r"[\d\W_]+$", "", deleet)
    flags, bits = [], None
    pool = _pool(pw)
    per = math.log2(pool)
    naive = len(pw) * per
    covered = [False] * len(pw)
    penalty = 0.0
    def cover(a, b, cost_bits, label):
        nonlocal penalty
        free = sum(1 for k in range(a, b) if not covered[k])
        if free < (b - a) // 2 or free == 0:
            return False
        for k in range(a, b):
            covered[k] = True
        penalty += max(0.0, free * per - cost_bits)
        flags.append(label)
        return True
    common_hit = None
    for cand, how in ((lower, "exact"), (deleet, "leetspeak"), (stripped, "with digits/symbols appended"), (deleet_stripped, "leetspeak with digits appended")):
        if cand and cand in COMMON:
            common_hit = how
            break
    if common_hit:
        flags.append(f"is one of the most common passwords ({common_hit})")
        bits = min(naive, 8.0)
    else:
        for w in sorted((c for c in COMMON if len(c) >= 5 and not c.isdigit()), key=len, reverse=True):
            for hay, tag in ((lower, ""), (deleet, " (with leetspeak)")):
                k = hay.find(w)
                if k != -1 and cover(k, k + len(w), 6.0, f"contains a very common password{tag}"):
                    break
        for m in re.finditer(r"(?<!\d)(?:19|20)\d{2}(?!\d)", pw):
            cover(m.start(), m.end(), 6.5, "looks like a year")
        for a, b, kind in _walk_runs(lower):
            cost = {"repeat": per, "sequence": per + 2, "keyboard": per + 3}[kind]
            cover(a, b, cost, {"repeat": "repeated characters", "sequence": "alphabetical/numeric sequence", "keyboard": "keyboard walk"}[kind])
        m = re.fullmatch(r"(.{2,}?)\1+", lower)
        if m:
            flags.append("a short chunk repeated")
            penalty += max(0.0, (len(pw) - len(m.group(1))) * per)
        if deleet != lower:
            known = {w for w in WORDS if len(w) >= 4} | {c for c in COMMON if len(c) >= 4 and c.isalpha()}
            if any(w in deleet for w in known):
                subs = sum(1 for a, b in zip(lower, deleet) if a != b)
                flags.append("uses predictable leetspeak substitutions (@ for a, 0 for o...)")
                penalty += min(subs, 4) * 1.0
        bits = max(0.0, naive - penalty)
        segs = re.split(r"[-_. ]+", pw)
        if len(segs) >= 2 and all(re.fullmatch(r"[A-Za-z][a-z]{2,9}", x) for x in segs):
            wordy = len(segs) * 12.5 + (len(segs) - 1) * 1.5
            if wordy < bits:
                bits = wordy
                flags.append(f"looks like a passphrase of {len(segs)} words: scored as dictionary words (~12.5 bits each), not as random letters")
        if len(set(pw)) <= 3 and len(pw) >= 4:
            bits = min(bits, len(set(pw)) * 3.0)
            flags.append("very few distinct characters")
    return round(bits, 1), flags, pool


def label_for(bits):
    for lim, name in ((28, "very weak"), (36, "weak"), (60, "fair"), (80, "strong")):
        if bits < lim:
            return name
    return "very strong"


@s.tool("score_password",
        "Estimate password strength offline (entropy estimate, common-password list, keyboard walks, repeats, sequences, years, leetspeak) with specific advice. "
        "WARNING: never paste a real password into any AI tool: it is sent to the service. Test a throwaway of similar style. The result never echoes the password.",
        {"password": {"type": "string", "description": "a throwaway or example password, never a real one"}}, ["password"])
def score_password(password):
    if not isinstance(password, str):
        raise ValueError("password must be a string")
    if not password:
        raise ValueError("password is empty")
    if len(password) > MAX_LEN:
        raise ValueError(f"password too long (limit {MAX_LEN} characters)")
    bits, flags, pool = analyse(password)
    label = label_for(bits)
    advice = []
    if any(f.startswith("is one of") for f in flags):
        advice.append("This is a famous password: attackers try it first. Pick something completely different.")
    if len(password) < 12:
        advice.append("Make it longer: aim for 14+ characters, or a passphrase of 5+ random words.")
    if "keyboard walk" in flags: advice.append("Avoid keyboard patterns such as qwerty or asdf.")
    if "alphabetical/numeric sequence" in flags: advice.append("Avoid sequences such as abc or 1234.")
    if "repeated characters" in flags or "a short chunk repeated" in flags: advice.append("Avoid repeated characters or repeated chunks.")
    if "looks like a year" in flags: advice.append("Avoid years (birth years, current year): they are easy to guess.")
    if any("leetspeak" in f for f in flags): advice.append("Swapping letters for look-alike symbols (a to @) barely helps; add unrelated words or length instead.")
    if any("very common password" in f for f in flags): advice.append("Do not build on a common word and tweak it.")
    if label in ("fair", "strong", "very strong") and not advice:
        advice.append("Good. Use it for one account only, and turn on two-factor authentication.")
    if label in ("weak", "very weak") and not advice:
        advice.append("Add length with random, unrelated words (a passphrase).")
    advice.append("Use a password manager so every account has a different password.")
    return {"strength": label, "entropy_bits_estimate": bits, "length": len(password), "character_pool_size": pool,
            "findings": flags, "advice": advice,
            "note": "Rough offline estimate. It cannot know leaked-password lists beyond ~100 common ones, or personal info an attacker may use. Never share a real password with an AI tool."}


@s.tool("generate_passphrase",
        "Generate a random passphrase from an embedded word list using the secrets module. Output passes through the AI conversation, so use it for demos or "
        "low-stakes accounts; for important accounts generate in your password manager. Never paste real passwords into AI tools.",
        {"words": {"type": "integer", "description": "3-12, default 5"}, "separator": {"type": "string", "description": "default '-'"},
         "capitalize": {"type": "boolean"}, "add_number": {"type": "boolean", "description": "append a random digit group"}})
def generate_passphrase(words=5, separator="-", capitalize=False, add_number=False):
    if isinstance(words, bool) or not isinstance(words, int) or not 3 <= words <= 12:
        raise ValueError("words must be a whole number from 3 to 12")
    if not isinstance(separator, str) or len(separator) > 3:
        raise ValueError("separator must be a string of at most 3 characters")
    pick = [secrets.choice(WORDS) for _ in range(words)]
    bits = words * math.log2(len(WORDS))
    if capitalize:
        pick = [w.capitalize() for w in pick]
    phrase = separator.join(pick)
    if add_number:
        phrase += separator + str(secrets.randbelow(100)).zfill(2)
        bits += math.log2(100)
    return {"passphrase": phrase, "entropy_bits": round(bits, 1), "word_list_size": len(WORDS),
            "note": "Entropy assumes the attacker knows the word list and method. 60+ bits is decent for online accounts; 77+ for offline attacks. This passphrase has been shown in an AI conversation."}


if __name__ == "__main__":
    s.run()
